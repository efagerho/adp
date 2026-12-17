use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{DecapsulationKey768, EncapsulationKey768, KeyExport, TryKeyInit};
use std::io;
use tiny_keccak::{Hasher, Kmac, Sha3};
use zeroize::Zeroizing;

pub(crate) type Secret<const N: usize = 32> = Zeroizing<[u8; N]>;

pub struct Identity {
    pub(crate) key: DecapsulationKey768,
    pub(crate) public: PublicKey,
}

#[derive(Clone)]
pub struct PublicKey {
    pub(crate) key: EncapsulationKey768,
    pub(crate) id: [u8; 32],
}

impl Identity {
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let key = DecapsulationKey768::from_seed((*seed).into());
        let public = PublicKey::from_key(key.encapsulation_key().clone());
        Self { key, public }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

impl PublicKey {
    /// Decode the FIPS 203 public key, including its modulus check.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        EncapsulationKey768::new_from_slice(bytes)
            .map(Self::from_key)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-768 public key")
            })
    }

    fn from_key(key: EncapsulationKey768) -> Self {
        let id = hash(&[&key.to_bytes()]);
        Self { key, id }
    }

    pub fn to_bytes(&self) -> [u8; 1184] {
        self.key.to_bytes().into()
    }

    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    pub fn identity_ref(&self) -> &[u8; 16] {
        self.id.first_chunk().unwrap()
    }
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut value = [0; N];
    getrandom::fill(&mut value).expect("operating system randomness unavailable");
    value
}

pub(crate) fn hash(fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3::v256();
    for field in fields {
        h.update(field);
    }
    let mut out = [0; 32];
    h.finalize(&mut out);
    out
}

// KMAC encodes the requested output length into the computation.
pub(crate) fn mac<const N: usize>(key: &[u8], purpose: &[u8], fields: &[&[u8]]) -> Secret<N> {
    let label = [b"ADP-".as_slice(), purpose, &[1]].concat();
    let mut h = Kmac::v256(key, &label);
    for field in fields {
        h.update(field);
    }
    let mut out = Secret::new([0; N]);
    h.finalize(out.as_mut());
    out
}

/// Encode a session record as nonce || ciphertext || tag.
pub(crate) fn seal(key: &Secret, aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let nonce = random();
    let encrypted = seal_with_nonce(key, &nonce, aad, msg);
    [nonce.as_slice(), &encrypted].concat()
}

pub(crate) fn open(key: &Secret, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, msg) = sealed.split_first_chunk::<24>()?;
    open_with_nonce(key, nonce, aad, msg)
}

pub(crate) fn seal_with_nonce(key: &Secret, nonce: &[u8; 24], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new((&**key).into())
        .encrypt(nonce.into(), Payload { msg, aad })
        .expect("UDP payload fits AEAD")
}

pub(crate) fn open_with_nonce(
    key: &Secret,
    nonce: &[u8; 24],
    aad: &[u8],
    msg: &[u8],
) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new((&**key).into())
        .decrypt(nonce.into(), Payload { msg, aad })
        .ok()
}
