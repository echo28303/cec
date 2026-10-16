//! Explicit S17 fixture fault projection. Authentic service operations are read
//! first; only this test coordinator's returned DATA is then selectively damaged.
//! The native protection verifier and provider mutation/fencing code are unchanged.
use super::*;
#[path = "controls_capacity.rs"]
mod capacity;

pub(super) fn capacity_controls(root: &Path, network: p::Id, target: &[u8]) -> Result<Vec<u8>> {
    capacity::run_capacity(root, network, target)
}

#[derive(Clone, Default)]
pub(super) enum EvidenceFault {
    #[default]
    None,
    OneCopy,
    DuplicateReceipt,
    ForeignExpected(u8),
    MissingObject {
        scope: u8,
        digest: p::Id,
    },
    MissingCatalog,
    CorruptReadback,
}
pub(super) fn configure(
    evidence: &mut EvidenceFault,
    lose_ack: &mut bool,
    omit_reply: &mut bool,
    body: &[u8],
) -> Result<()> {
    if body == [14] {
        *lose_ack = true;
        return Ok(());
    }
    // Parse before mutation so a malformed control cannot partially change the
    // selected fixture state. Clear disarms every pending transport fault too.
    let next = EvidenceFault::parse(body)?;
    if matches!(next, EvidenceFault::None) {
        *lose_ack = false;
        *omit_reply = false;
    }
    *evidence = next;
    Ok(())
}
impl EvidenceFault {
    pub(super) fn parse(body: &[u8]) -> Result<Self> {
        match body {
            [0] => Ok(Self::None),
            [1] => Ok(Self::OneCopy),
            [2] => Ok(Self::DuplicateReceipt),
            [4, field @ 0..=6] => Ok(Self::ForeignExpected(*field)),
            [5, scope @ 0..=1, rest @ ..] if rest.len() == 32 => Ok(Self::MissingObject {
                scope: *scope,
                digest: rest.try_into().map_err(|_| Error::Invalid)?,
            }),
            [9] => Ok(Self::MissingCatalog),
            [11] => Ok(Self::CorruptReadback),
            _ => Err(Error::Invalid),
        }
    }
    pub(super) fn apply(&self, raw: Vec<u8>) -> Result<Vec<u8>> {
        if matches!(self, Self::None) {
            return Ok(raw);
        }
        let mut r = l::Cursor::new(&raw);
        r.tag(b"PNDRS17CV\x01")?;
        let pair = r.blob(4096)?.to_vec();
        let mut sections = Vec::new();
        for _ in 0..4 {
            sections.push(Section::decode(&mut r)?);
        }
        r.end()?;
        match self {
            Self::None => (),
            Self::OneCopy => {
                for section in &mut sections[2..] {
                    section.sets.clear();
                    section.objects.clear();
                }
            }
            Self::DuplicateReceipt => {
                let genuine = sections[0]
                    .sets
                    .first()
                    .ok_or(Error::MissingObject)?
                    .1
                    .clone();
                sections[2].sets.first_mut().ok_or(Error::MissingObject)?.1 = genuine;
            }
            Self::ForeignExpected(field) => {
                // Each expectation remains independent of the genuine signed
                // receipt. Fields: service/grant/namespace/request/object/set/term.
                let offset = [43, 171, 75, 203, 381, 299, 355][*field as usize];
                let expected = &mut sections[0].sets.first_mut().ok_or(Error::MissingObject)?.0;
                *expected.get_mut(offset).ok_or(Error::Invalid)? ^= 1;
            }
            Self::MissingObject { scope, digest } => {
                let mut removed = 0;
                for section in &mut sections {
                    if section.scope == *scope {
                        let before = section.objects.len();
                        section.objects.retain(|(a, _)| a[36..68] != *digest);
                        removed += before - section.objects.len();
                    }
                }
                l::need(removed == 2)?;
            }
            Self::MissingCatalog => {
                l::need(sections.iter().any(|s| !s.events.is_empty()))?;
                for section in &mut sections {
                    section.events.clear();
                }
            }
            Self::CorruptReadback => {
                let bytes = &mut sections[0]
                    .objects
                    .first_mut()
                    .ok_or(Error::MissingObject)?
                    .1;
                *bytes.first_mut().ok_or(Error::MissingObject)? ^= 1;
            }
        }
        let mut out = b"PNDRS17CV\x01".to_vec();
        l::blob(&mut out, &pair)?;
        for section in sections {
            section.encode(&mut out)?;
        }
        Ok(out)
    }
}
struct Section {
    scope: u8,
    enrollment: Vec<u8>,
    challenge: p::Id,
    head: Vec<u8>,
    events: Vec<Vec<u8>>,
    sets: Vec<(Vec<u8>, Vec<u8>)>,
    objects: Vec<([u8; 140], Vec<u8>)>,
}
impl Section {
    fn decode(r: &mut l::Cursor<'_>) -> Result<Self> {
        let scope = r.byte()?;
        l::need(scope <= 1)?;
        let enrollment = r.take(32 * 9 + 8)?.to_vec();
        let challenge = r.array()?;
        let head = r.blob(307)?.to_vec();
        let count = u16::from_be_bytes(r.array()?) as usize;
        l::need(count <= 256)?;
        let mut events = Vec::new();
        for _ in 0..count {
            events.push(r.blob(c::MAX_EVENT)?.to_vec());
        }
        let count = r.byte()? as usize;
        l::need(count <= 12)?;
        let mut sets = Vec::new();
        for _ in 0..count {
            sets.push((
                r.blob(a::MAX_PROTECTED)?.to_vec(),
                r.blob(a::MAX_PROTECTED)?.to_vec(),
            ));
        }
        let count = r.byte()? as usize;
        l::need(count <= 54)?;
        let mut objects = Vec::new();
        for _ in 0..count {
            objects.push((r.array()?, r.blob(65536)?.to_vec()));
        }
        Ok(Self {
            scope,
            enrollment,
            challenge,
            head,
            events,
            sets,
            objects,
        })
    }
    fn encode(self, out: &mut Vec<u8>) -> Result<()> {
        out.push(self.scope);
        out.extend(self.enrollment);
        out.extend(self.challenge);
        l::blob(out, &self.head)?;
        out.extend((self.events.len() as u16).to_be_bytes());
        for event in self.events {
            l::blob(out, &event)?;
        }
        out.push(self.sets.len() as u8);
        for (expected, receipt) in self.sets {
            l::blob(out, &expected)?;
            l::blob(out, &receipt)?;
        }
        out.push(self.objects.len() as u8);
        for (association, bytes) in self.objects {
            out.extend(association);
            l::blob(out, &bytes)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_controls_are_explicit_and_do_not_accept_unknown_operations() {
        for bytes in [&[0][..], &[1], &[2], &[4, 0], &[4, 6], &[9], &[11]] {
            assert!(EvidenceFault::parse(bytes).is_ok(), "S17_CONTROL_KNOWN");
        }
        for bytes in [&[][..], &[3], &[4, 7], &[5, 2], &[14], &[0, 0]] {
            assert!(EvidenceFault::parse(bytes).is_err(), "S17_CONTROL_REFUSED");
        }
        let mut missing = vec![5, 1];
        missing.extend([7; 32]);
        assert!(EvidenceFault::parse(&missing).is_ok(), "S17_CONTROL_OBJECT");
        missing.push(0);
        assert!(EvidenceFault::parse(&missing).is_err(), "S17_CONTROL_BOUND");
    }
    #[test]
    fn clear_disarms_pending_escape_reply_loss() {
        let mut evidence = EvidenceFault::OneCopy;
        let mut lose_ack = false;
        let mut omit_reply = true;
        assert!(configure(&mut evidence, &mut lose_ack, &mut omit_reply, &[14]).is_ok());
        assert!(lose_ack, "S17_CONTROL_ACK_ARMED");
        assert!(configure(&mut evidence, &mut lose_ack, &mut omit_reply, &[0]).is_ok());
        assert!(
            matches!(evidence, EvidenceFault::None),
            "S17_CONTROL_CLEARED",
        );
        assert!(!lose_ack && !omit_reply, "S17_CONTROL_ACK_DISARMED");
        assert!(configure(&mut evidence, &mut lose_ack, &mut omit_reply, &[255]).is_err());
        assert!(
            matches!(evidence, EvidenceFault::None) && !lose_ack && !omit_reply,
            "S17_CONTROL_INVALID_NO_MUTATION",
        );
    }
}
