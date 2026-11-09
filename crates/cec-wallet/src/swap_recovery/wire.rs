//! Fixed ordered versioned records; no archive names or executable authority.
use super::*;
const MAGIC: &[u8; 10] = b"CECS08RC\0\x01";
fn blob(out: &mut Vec<u8>, raw: &[u8], cap: usize) -> Result<()> {
    require(
        raw.len() <= cap
            && raw.len() <= u32::MAX as usize
            && out
                .len()
                .checked_add(4)
                .and_then(|n| n.checked_add(raw.len()))
                .is_some_and(|n| n <= MAX_PLAINTEXT),
    )?;
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw);
    Ok(())
}
pub(super) fn encode(p: &Payload) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(MAGIC.to_vec());
    out.push(u8::from(p.synthetic));
    out.extend(p.recipient);
    out.extend(p.checkpoint);
    out.extend(p.signer.iter());
    let inputs = Zeroizing::new(serde_json::to_vec(&p.inputs).map_err(|_| WalletError::Artifact)?);
    blob(&mut out, &inputs, 256 * 1024)?;
    blob(&mut out, &p.native, MAX_NATIVE)?;
    blob(&mut out, &p.kit, MAX_KIT)?;
    blob(&mut out, &p.card, MAX_CARD)?;
    blob(&mut out, &p.selection, MAX_SELECTION)?;
    let journal =
        Zeroizing::new(serde_json::to_vec(&p.journal).map_err(|_| WalletError::Artifact)?);
    blob(&mut out, &journal, 260 * 1024 * 1024)?;
    Ok(out)
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&n| n <= self.raw.len())
            .ok_or(WalletError::Artifact)?;
        let b = &self.raw[self.at..end];
        self.at = end;
        Ok(b)
    }
    fn blob(&mut self, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
        let n = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        ) as usize;
        require(n <= cap)?;
        Ok(Zeroizing::new(self.take(n)?.to_vec()))
    }
}
pub(super) fn decode(raw: &[u8]) -> Result<Payload> {
    require(raw.len() <= MAX_PLAINTEXT)?;
    let mut r = Reader { raw, at: 0 };
    require(r.take(10)? == MAGIC)?;
    let synthetic = match r.take(1)?[0] {
        0 => false,
        #[cfg(test)]
        1 => true,
        _ => return Err(WalletError::Artifact),
    };
    let recipient = r.take(32)?.try_into().map_err(|_| WalletError::Artifact)?;
    let checkpoint = r.take(32)?.try_into().map_err(|_| WalletError::Artifact)?;
    let signer = Zeroizing::new(r.take(32)?.try_into().map_err(|_| WalletError::Artifact)?);
    let input_raw = r.blob(256 * 1024)?;
    let inputs: CaptureInputs =
        serde_json::from_slice(&input_raw).map_err(|_| WalletError::Artifact)?;
    require(
        serde_json::to_vec(&inputs).map_err(|_| WalletError::Artifact)? == input_raw.as_slice(),
    )?;
    require(
        inputs.signed_terms.len() <= cec_swap_core::nam_terms::MAX_ENVELOPE
            && inputs.expected_terms.len() <= 256,
    )?;
    let native = r.blob(MAX_NATIVE)?;
    let kit = r.blob(MAX_KIT)?;
    let card = r.blob(MAX_CARD)?;
    let selection = r.blob(MAX_SELECTION)?;
    let journal_raw = r.blob(260 * 1024 * 1024)?;
    let journal: PortableJournal =
        serde_json::from_slice(&journal_raw).map_err(|_| WalletError::Artifact)?;
    let canonical_journal =
        Zeroizing::new(serde_json::to_vec(&journal).map_err(|_| WalletError::Artifact)?);
    require(canonical_journal.as_slice() == journal_raw.as_slice() && r.at == raw.len())?;
    external(journal.validate())?;
    Ok(Payload {
        inputs,
        recipient,
        checkpoint,
        native,
        kit,
        card,
        selection,
        journal,
        signer,
        synthetic,
    })
}
