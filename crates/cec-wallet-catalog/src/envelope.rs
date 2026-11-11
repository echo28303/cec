use crate::{Error, Result, Scope, StorageKey, model::MAX_PLAINTEXT};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CECW03C2";
const FORMAT: u16 = 1;
const HEADER: usize = 8 + 2 + 1 + 24 + 4;
pub(crate) const MAX_CIPHERTEXT: usize = HEADER + MAX_PLAINTEXT + 16;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Live = 1,
    Checkpoint = 2,
    Lineage = 3,
    Candidate = 4,
}

fn aad(header: &[u8], scope: Scope) -> Vec<u8> {
    let mut bytes = b"CEC-W03-CATALOG-AEAD\0".to_vec();
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(&scope.wallet_id);
    bytes.extend_from_slice(&scope.root_ref);
    bytes
}

pub(crate) fn seal(
    key: &StorageKey,
    scope: Scope,
    kind: Kind,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::Limit);
    }
    let mut nonce = [0; 24];
    #[cfg(test)]
    crate::fault::hit(crate::fault::Point::Nonce)?;
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::Entropy)?;
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT.to_be_bytes());
    header.push(kind as u8);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&((plaintext.len() + 16) as u32).to_be_bytes());
    // In-place encryption ensures even a failed cipher call drops the owned raw
    // plaintext inside Zeroizing. Only authenticated ciphertext leaves this scope.
    let mut payload = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
    payload.extend_from_slice(plaintext);
    XChaCha20Poly1305::new((&*key.0).into())
        .encrypt_in_place(
            XNonce::from_slice(&nonce),
            &aad(&header, scope),
            &mut *payload,
        )
        .map_err(|_| Error::Authentication)?;
    header.extend_from_slice(&payload);
    Ok(header)
}

pub(crate) fn open(
    key: &StorageKey,
    scope: Scope,
    kind: Kind,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > MAX_CIPHERTEXT {
        return Err(Error::Limit);
    }
    if bytes.len() < HEADER + 16
        || &bytes[..8] != MAGIC
        || bytes[8..10] != FORMAT.to_be_bytes()
        || bytes[10] != kind as u8
    {
        return Err(Error::Invalid);
    }
    let length = u32::from_be_bytes(bytes[35..39].try_into().map_err(|_| Error::Invalid)?) as usize;
    if length != bytes.len() - HEADER {
        return Err(Error::Invalid);
    }
    let mut plaintext = Zeroizing::new(bytes[HEADER..].to_vec());
    XChaCha20Poly1305::new((&*key.0).into())
        .decrypt_in_place(
            XNonce::from_slice(&bytes[11..35]),
            &aad(&bytes[..HEADER], scope),
            &mut *plaintext,
        )
        .map_err(|_| Error::Authentication)?;
    Ok(plaintext)
}
