//! Current authenticated arrangement admission and exact proof-history DATA joins.
use super::*;
use pndr_mailbox::{migration as m13, migration::wire as aw, migration_client as mc};

pub(super) struct OwnerContext {
    arrangement: p::Id,
    admission_pair: p::Id,
    admission: [mc::Client; 2],
    pub(super) retention_until: u64,
}

/// Current-format callers reuse only the authenticated arrangement carrier.
/// Their own owner worker owns encryption; the historical S13 owner kit path
/// is deliberately unavailable through this context.
pub(super) fn install_admission_context(
    coordinator: &mut Coordinator,
    arrangement: p::Id,
    admission: [mc::Client; 2],
    retention_until: u64,
) -> Result<()> {
    coordinator.s13 = Some(OwnerContext {
        arrangement,
        admission_pair: checked(coordinator.pair.identity())?,
        admission,
        retention_until,
    });
    Ok(())
}

fn wire<T>(v: aw::Result<T>) -> Result<T> {
    v.map_err(|_| Error::Denied)
}

pub(super) fn admission(c: &Coordinator, i: usize, request: &[u8]) -> Result<Vec<u8>> {
    let context = c.s13.as_ref().ok_or(Error::Denied)?;
    let client = context.admission.get(i).ok_or(Error::Denied)?;
    let service = c.services.get(i).ok_or(Error::Denied)?;
    l::need(
        context.admission_pair == checked(c.pair.identity())?
            && client.endpoint == service.endpoint
            && client.capability.right() == m13::DISCOVERY
            && client.capability.namespace() == service.enrollment.namespace,
    )?;
    // Keep the exact S10 request inside the authenticated current arrangement.
    // These original per-service scopes came from the owner-authenticated kit.
    let mut body = context.arrangement.to_vec();
    l::blob(&mut body, request)?;
    client.call(m13::ADMISSION, &body)
}

/// Authenticated finite epoch walk shared with the current replacement adapter.
/// The caller verifies the complete AnchorProof/directory before using its DATA.
pub(super) struct HistoricalTransaction {
    pub(super) epoch: usize,
    pub(super) pair: w::Pair,
    pub(super) transaction: v::Transaction,
    pub(super) native_committed: bool,
}

/// Resolve only receipt edges already authenticated by the complete proof.
/// Callers still freshly challenge each selected catalog and ciphertext copy.
pub(super) fn resolved_receipt_data(
    enrollment: &aw::Enrollment,
    proof: &aw::AnchorProof,
    retirements: &[&aw::Translation],
    source_slot: usize,
    original: &[u8; 140],
    current_slot: usize,
    catalog: &c::VerifiedCatalogPrefix,
    metrics: &Metrics,
) -> Result<p::Receipt> {
    let mut reachable = std::collections::BTreeSet::from([(source_slot as u8, *original)]);
    let edges = proof
        .epochs
        .iter()
        .filter_map(|epoch| epoch.transition.as_ref())
        .flat_map(|transition| transition.translation.entries.iter())
        .chain(
            retirements
                .iter()
                .flat_map(|translation| translation.entries.iter()),
        );
    let mut verified_edges = Vec::new();
    for edge in edges {
        let source_pin = p::Pin::new(
            enrollment.network,
            enrollment.domains[edge.source_slot as usize].key,
            metrics,
        )?;
        let destination_pin = p::Pin::new(
            enrollment.network,
            enrollment.domains[edge.target_slot as usize].key,
            metrics,
        )?;
        let source_object = edge
            .source
            .get(170..202)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let destination_object = edge
            .destination
            .get(170..202)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let source = p::Receipt::verify(
            &edge.source,
            &source_pin,
            &enrollment.namespaces[edge.source_slot as usize],
            &source_object,
            metrics,
        );
        let destination = p::Receipt::verify(
            &edge.destination,
            &destination_pin,
            &enrollment.namespaces[edge.target_slot as usize],
            &destination_object,
            metrics,
        );
        if let (Ok(source), Ok(destination)) = (source, destination) {
            let source = encode_association(&a::Association::from_receipt(&source));
            verified_edges.push((
                edge.source_slot,
                source,
                edge.target_slot,
                encode_association(&a::Association::from_receipt(&destination)),
            ));
        }
    }
    // A finite receipt graph handles both the survivor's transition maps
    // and departing-only associations authenticated by complete copy READYs.
    for _ in 0..=2 * aw::MAX_REPLACEMENTS {
        let mut next = reachable.clone();
        for (source_slot, source, target_slot, destination) in &verified_edges {
            if reachable.contains(&(*source_slot, *source)) {
                next.insert((*target_slot, *destination));
            }
        }
        if next == reachable {
            break;
        }
        reachable = next;
    }
    catalog
        .objects()
        .iter()
        .find(|receipt| {
            reachable.contains(&(
                current_slot as u8,
                encode_association(&a::Association::from_receipt(receipt)),
            ))
        })
        .cloned()
        .ok_or(Error::Denied)
}

pub(super) fn proof_history(
    enrollment: &aw::Enrollment,
    proof: &aw::AnchorProof,
) -> Result<Vec<HistoricalTransaction>> {
    let mut pair = wire(aw::Arrangement::genesis(enrollment))?
        .pair(enrollment)
        .map_err(|_| Error::Denied)?;
    let mut floors =
        [m13::pndr_terminal::TerminalFloor::genesis(&pair).map_err(|_| Error::Denied)?; 2];
    let mut out = Vec::new();
    for (epoch_index, epoch) in proof.epochs.iter().enumerate() {
        for history in &epoch.history {
            let statement = checked(w::Statement::parse_for_capacity(
                &history.statement,
                enrollment.capacity,
            ))?;
            let records: Vec<_> = history.records.iter().map(Vec::as_slice).collect();
            let prefix = m13::pndr_terminal::TerminalPrefix::verify(
                &pair,
                statement.clone(),
                floors,
                &records,
            )
            .map_err(|_| Error::Denied)?;
            floors = prefix.ending_floors();
            let native_committed = prefix.committed_native().is_some();
            out.push(HistoricalTransaction {
                epoch: epoch_index,
                pair: pair.clone(),
                transaction: v::Transaction {
                    statement,
                    records: history
                        .records
                        .iter()
                        .map(|raw| checked(w::Record::parse(raw, &pair)))
                        .collect::<Result<Vec<_>>>()?,
                },
                native_committed,
            });
        }
        if let Some(transition) = &epoch.transition {
            pair = wire(transition.intent.new.pair(enrollment))?;
            floors =
                [m13::pndr_terminal::TerminalFloor::genesis(&pair).map_err(|_| Error::Denied)?; 2];
        }
    }
    Ok(out)
}

pub(super) fn archive_bindings_data(
    enrollment: &aw::Enrollment,
    proof: &aw::AnchorProof,
    limit: usize,
) -> Result<Vec<w::NativeBinding>> {
    let mut bindings = vec![enrollment.initial_native.clone()];
    for epoch in &proof.epochs {
        for history in &epoch.history {
            let statement = checked(w::Statement::parse_for_capacity(
                &history.statement,
                enrollment.capacity,
            ))?;
            if statement.kind == w::PUBLISH {
                if let Some(old) = bindings
                    .iter()
                    .find(|old| old.head == statement.native.head)
                {
                    l::need(old == &statement.native)?;
                } else {
                    bindings.push(statement.native);
                }
            }
        }
    }
    l::need(bindings.len() <= limit)?;
    Ok(bindings)
}

// A settled A record is sent to B only when a subsequent operation actually
// needs the complete predecessor. Stopping original A after the prior settled
// write therefore leaves B's real authenticated resolved four-record prefix,
// never a manufactured/deleted A settlement or a full5 proof hidden in DATA.
pub(super) fn retain_previous(c: &Coordinator) -> Result<()> {
    let previous = match c.current() {
        Ok(tx) => tx,
        Err(Error::MissingObject) => return Ok(()),
        Err(error) => return Err(error),
    };
    certificate(&c.pair, &previous)?;
    c.call(
        1,
        v::RETAIN_TERMINAL,
        &c.services[1].recovery,
        checked(previous.statement.identity())?,
        &previous.encode()?,
    )?;
    Ok(())
}
