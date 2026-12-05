use crate::error::Error;
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use zeroize::{Zeroize, Zeroizing};

pub const WINDOW_SIZE: u64 = 32;
pub const DH_RATCHET_INTERVAL: u64 = 10;

type HmacSha256 = Hmac<Sha256>;

/// A root key zeroized when replaced by an ephemeral DH ratchet step.
#[derive(Clone, Zeroize)]
pub struct RootKey([u8; 32]);

impl RootKey {
    /// Imports a 32-byte root key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the root key bytes for HKDF input.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A directional HMAC-SHA256 chain with replay, old-frame, and skipped-key tracking.
pub struct SymmetricRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    send_counter: u64,
    receive_counter: u64,
    highest_received: u64,
    skipped_keys: HashMap<u64, [u8; 32]>,
    seen: HashSet<u64>,
}

impl SymmetricRatchet {
    /// Initializes independent send or receive state from a directional chain key.
    pub fn new(chain_key: [u8; 32]) -> Self {
        Self {
            chain_key: Zeroizing::new(chain_key),
            send_counter: 0,
            receive_counter: 0,
            highest_received: 0,
            skipped_keys: HashMap::new(),
            seen: HashSet::new(),
        }
    }

    /// Replaces the chain after a DH step while retaining packet counters.
    /// This method zeroizes old skipped message keys before clearing the cache.
    pub fn set_chain_key(&mut self, key: [u8; 32]) {
        self.chain_key.zeroize();
        *self.chain_key = key;
        for key in self.skipped_keys.values_mut() {
            key.zeroize();
        }
        self.skipped_keys.clear();
    }

    /// Derives and zeroizes one per-message key, returning its 64-bit sequence.
    pub fn next_send_key(&mut self) -> ([u8; 32], u64) {
        let counter = self.send_counter;
        self.send_counter = self.send_counter.wrapping_add(1);
        let (message_key, next_chain) = derive_chain_step(&self.chain_key);
        self.chain_key.zeroize();
        *self.chain_key = next_chain;
        (message_key, counter)
    }

    /// Accepts in-window out-of-order counters and rejects replayed/too-old frames.
    pub fn receive_key(&mut self, counter: u64) -> Result<[u8; 32], Error> {
        if self.seen.contains(&counter) {
            return Err(Error::ReplayDetected);
        }
        if counter < self.highest_received.saturating_sub(WINDOW_SIZE - 1) {
            return Err(Error::TooOld);
        }
        let message_key = if let Some(mut key) = self.skipped_keys.remove(&counter) {
            let result = key;
            key.zeroize();
            result
        } else {
            if counter < self.receive_counter {
                return Err(Error::TooOld);
            }
            while self.receive_counter < counter {
                let (key, next_chain) = derive_chain_step(&self.chain_key);
                self.skipped_keys.insert(self.receive_counter, key);
                self.chain_key.zeroize();
                *self.chain_key = next_chain;
                self.receive_counter += 1;
            }
            let (key, next_chain) = derive_chain_step(&self.chain_key);
            self.chain_key.zeroize();
            *self.chain_key = next_chain;
            self.receive_counter += 1;
            key
        };
        if counter >= self.highest_received {
            self.highest_received = counter.saturating_add(1);
        }
        self.seen.insert(counter);
        Ok(message_key)
    }

    /// Reports whether this exact sequence number was already authenticated.
    pub fn has_seen(&self, counter: u64) -> bool {
        self.seen.contains(&counter)
    }
}

impl Drop for SymmetricRatchet {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        for key in self.skipped_keys.values_mut() {
            key.zeroize();
        }
        self.skipped_keys.clear();
        self.seen.clear();
    }
}

fn derive_chain_step(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut message_mac = <HmacSha256 as Mac>::new_from_slice(chain_key).expect("HMAC accepts 32 bytes");
    message_mac.update(&[0x01]);
    let message_key: [u8; 32] = message_mac.finalize().into_bytes().into();

    let mut chain_mac = <HmacSha256 as Mac>::new_from_slice(chain_key).expect("HMAC accepts 32 bytes");
    chain_mac.update(&[0x02]);
    let next_chain: [u8; 32] = chain_mac.finalize().into_bytes().into();
    (message_key, next_chain)
}

/// Encrypts plaintext with ChaCha20-Poly1305 and binds frame header fields as AAD.
pub fn ratchet_encrypt(
    message_key: &[u8; 32],
    counter: u64,
    frame_type: u8,
    flags: u8,
    ratchet_pk: &[u8; 32],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let cipher = ChaCha20Poly1305::new_from_slice(message_key).map_err(|_| Error::Crypto)?;
    let nonce = nonce_for(counter);
    let aad = build_aad(frame_type, counter, flags, ratchet_pk);
    let encrypted = cipher
        .encrypt(&nonce.into(), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| Error::AeadFailure)?;
    if encrypted.len() < 16 {
        return Err(Error::AeadFailure);
    }
    let tag_index = encrypted.len() - 16;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&encrypted[tag_index..]);
    Ok((encrypted[..tag_index].to_vec(), tag))
}

/// Authenticates and decrypts ciphertext using the exact counter/header AAD.
/// Any mismatch returns AEAD failure without returning partial plaintext.
pub fn ratchet_decrypt(
    message_key: &[u8; 32],
    counter: u64,
    frame_type: u8,
    flags: u8,
    ratchet_pk: &[u8; 32],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let cipher = ChaCha20Poly1305::new_from_slice(message_key).map_err(|_| Error::Crypto)?;
    let nonce = nonce_for(counter);
    let aad = build_aad(frame_type, counter, flags, ratchet_pk);
    let mut encrypted = Vec::with_capacity(ciphertext.len() + 16);
    encrypted.extend_from_slice(ciphertext);
    encrypted.extend_from_slice(tag);
    cipher
        .decrypt(&nonce.into(), Payload { msg: &encrypted, aad: &aad })
        .map_err(|_| Error::AeadFailure)
}

fn nonce_for(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Builds the 42-byte associated data from frame type, counter, flags, and ratchet key.
pub fn build_aad(frame_type: u8, counter: u64, flags: u8, ratchet_pk: &[u8; 32]) -> [u8; 42] {
    let mut aad = [0u8; 42];
    aad[0] = frame_type;
    aad[1..9].copy_from_slice(&counter.to_be_bytes());
    aad[9] = flags;
    aad[10..42].copy_from_slice(ratchet_pk);
    aad
}

/// Performs one ephemeral DH root-step derivation with HKDF-SHA256.
/// The returned root and directional chain keys provide post-compromise healing.
pub fn dh_ratchet_keys(
    root_key: &[u8; 32],
    shared_secret: &[u8; 32],
    initiator: bool,
) -> Result<([u8; 32], [u8; 32], [u8; 32]), Error> {
    use hkdf::Hkdf;
    let hkdf = Hkdf::<Sha256>::new(Some(root_key), shared_secret);
    let mut root = [0u8; 32];
    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    hkdf.expand(b"cw-dh-root", &mut root).map_err(|_| Error::Crypto)?;
    hkdf.expand(b"cw-dh-chain-i2r", &mut i2r).map_err(|_| Error::Crypto)?;
    hkdf.expand(b"cw-dh-chain-r2i", &mut r2i).map_err(|_| Error::Crypto)?;
    let _ = initiator;
    Ok((root, i2r, r2i))
}

