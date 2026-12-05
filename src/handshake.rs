use crate::{
    error::Error,
    framing::{read_frame, write_frame, Frame},
    identity::Identity,
};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use rand::rngs::OsRng;
use zeroize::Zeroize;

pub const PROTOCOL_VERSION: u8 = 1;
pub const CLIENT_HELLO: u8 = 0x01;
pub const SERVER_HELLO: u8 = 0x02;

/// Session keys derived only after both identities and the full handshake transcript verify.
#[derive(Clone)]
pub struct SessionKeys {
    pub root_key: [u8; 32],
    pub initiator_chain: [u8; 32],
    pub responder_chain: [u8; 32],
    pub local_dh_secret: StaticSecret,
    pub peer_dh_public: PublicKey,
}

impl Zeroize for SessionKeys {
    fn zeroize(&mut self) {
        self.root_key.zeroize();
        self.initiator_chain.zeroize();
        self.responder_chain.zeroize();
    }
}

/// The result of a successful mutual handshake.
pub struct HandshakeResult {
    pub keys: SessionKeys,
    pub transcript_hash: [u8; 32],
}

fn m1(identity: &Identity, eph_public: &PublicKey, nonce: &[u8; 32]) -> [u8; 97] {
    let mut payload = [0u8; 97];
    payload[0] = PROTOCOL_VERSION;
    payload[1..33].copy_from_slice(&identity.public_bytes());
    payload[33..65].copy_from_slice(eph_public.as_bytes());
    payload[65..97].copy_from_slice(nonce);
    payload
}

fn m2(identity: &Identity, eph_public: &PublicKey, nonce: &[u8; 32]) -> [u8; 97] {
    m1(identity, eph_public, nonce)
}

fn all_zero(bytes: &[u8]) -> bool {
    let mut result = 0u8;
    for byte in bytes {
        result |= byte;
    }
    result == 0
}

/// Runs the initiator side of the two-message mutual handshake.
///
/// The responder identity is pinned by the caller. Ed25519 verification and the
/// identity payload check occur before X25519 or HKDF session-key derivation.
pub async fn client_handshake<R, W>(
    reader: &mut R,
    writer: &mut W,
    identity: &Identity,
    responder_identity: &VerifyingKey,
) -> Result<HandshakeResult, Error>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let local_secret = StaticSecret::random_from_rng(&mut OsRng);
    let local_public = PublicKey::from(&local_secret);
    let mut nonce_a = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce_a);
    let m1_bytes = m1(identity, &local_public, &nonce_a);
    let mut signed_a = Vec::with_capacity(161);
    signed_a.extend_from_slice(&m1_bytes);
    let sig_a = identity.sign(&[b"PAWL255-v1-INIT".as_slice(), &m1_bytes].concat());
    signed_a.extend_from_slice(&sig_a.to_bytes());
    write_frame(writer, &Frame { frame_type: CLIENT_HELLO, body: signed_a }).await?;

    let server_frame = read_frame(reader).await?;
    if server_frame.frame_type != SERVER_HELLO {
        return Err(Error::FrameTypeMismatch);
    }
    if server_frame.body.len() != 161 {
        return Err(Error::Malformed);
    }
    let m2_bytes: [u8; 97] = server_frame.body[..97].try_into().map_err(|_| Error::Malformed)?;
    let sig_b = Signature::from_bytes(
        &server_frame.body[97..161].try_into().map_err(|_| Error::Malformed)?,
    );
    if m2_bytes[0] != PROTOCOL_VERSION {
        return Err(Error::InvalidVersion);
    }
    if m2_bytes[1..33] != responder_identity.to_bytes() {
        return Err(Error::InvalidIdentityKey);
    }
    let mut transcript_b = Vec::with_capacity(18 + 97 + 64 + 97);
    transcript_b.extend_from_slice(b"PAWL255-v1-RESP");
    transcript_b.extend_from_slice(&m1_bytes);
    transcript_b.extend_from_slice(&sig_a.to_bytes());
    transcript_b.extend_from_slice(&m2_bytes);
    if responder_identity.verify_strict(&transcript_b, &sig_b).is_err() {
        return Err(Error::InvalidSignature);
    }
    let peer_public = PublicKey::from(<[u8; 32]>::try_from(&m2_bytes[33..65]).map_err(|_| Error::Malformed)?);
    let shared = local_secret.diffie_hellman(&peer_public);
    let shared_bytes = shared.as_bytes();
    if all_zero(shared_bytes) {
        return Err(Error::InvalidX25519Key);
    }

    let mut transcript_hash_input = Vec::with_capacity(322);
    transcript_hash_input.extend_from_slice(&m1_bytes);
    transcript_hash_input.extend_from_slice(&sig_a.to_bytes());
    transcript_hash_input.extend_from_slice(&m2_bytes);
    transcript_hash_input.extend_from_slice(&sig_b.to_bytes());
    let transcript_hash: [u8; 32] = Sha256::digest(&transcript_hash_input).into();

    let hkdf = Hkdf::<Sha256>::new(Some(&transcript_hash), shared_bytes);
    let mut root = [0u8; 32];
    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    hkdf.expand(b"cw-root", &mut root).map_err(|_| Error::Crypto)?;
    hkdf.expand(b"cw-chain-i2r", &mut i2r).map_err(|_| Error::Crypto)?;
    hkdf.expand(b"cw-chain-r2i", &mut r2i).map_err(|_| Error::Crypto)?;

    let keys = SessionKeys {
        root_key: root,
        initiator_chain: i2r,
        responder_chain: r2i,
        local_dh_secret: local_secret,
        peer_dh_public: peer_public,
    };
    root.zeroize();
    i2r.zeroize();
    r2i.zeroize();
    Ok(HandshakeResult { keys, transcript_hash })
}

/// Runs the responder side of the two-message mutual handshake.
///
/// The initiator is rejected before ServerHello emission if its pinned Ed25519
/// identity or domain-separated signature does not match the transcript.
pub async fn server_handshake<R, W>(
    reader: &mut R,
    writer: &mut W,
    identity: &Identity,
    initiator_identity: &VerifyingKey,
) -> Result<HandshakeResult, Error>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let client_frame = read_frame(reader).await?;
    if client_frame.frame_type != CLIENT_HELLO {
        return Err(Error::FrameTypeMismatch);
    }
    if client_frame.body.len() != 161 {
        return Err(Error::Malformed);
    }
    let m1_bytes: [u8; 97] = client_frame.body[..97].try_into().map_err(|_| Error::Malformed)?;
    let sig_a = Signature::from_bytes(
        &client_frame.body[97..161].try_into().map_err(|_| Error::Malformed)?,
    );
    if m1_bytes[0] != PROTOCOL_VERSION {
        return Err(Error::InvalidVersion);
    }
    if m1_bytes[1..33] != initiator_identity.to_bytes() {
        return Err(Error::InvalidIdentityKey);
    }
    if initiator_identity.verify_strict(&[b"PAWL255-v1-INIT".as_slice(), &m1_bytes].concat(), &sig_a).is_err() {
        return Err(Error::InvalidSignature);
    }

    let local_secret = StaticSecret::random_from_rng(&mut OsRng);
    let local_public = PublicKey::from(&local_secret);
    let mut nonce_b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce_b);
    let m2_bytes = m2(identity, &local_public, &nonce_b);
    let sig_b = identity.sign(&[b"PAWL255-v1-RESP".as_slice(), &m1_bytes, &sig_a.to_bytes(), &m2_bytes].concat());
    let mut signed_b = Vec::with_capacity(161);
    signed_b.extend_from_slice(&m2_bytes);
    signed_b.extend_from_slice(&sig_b.to_bytes());
    write_frame(writer, &Frame { frame_type: SERVER_HELLO, body: signed_b }).await?;

    let peer_public = PublicKey::from(<[u8; 32]>::try_from(&m1_bytes[33..65]).map_err(|_| Error::Malformed)?);
    let shared = local_secret.diffie_hellman(&peer_public);
    let shared_bytes = shared.as_bytes();
    if all_zero(shared_bytes) {
        return Err(Error::InvalidX25519Key);
    }

    let mut transcript_hash_input = Vec::with_capacity(322);
    transcript_hash_input.extend_from_slice(&m1_bytes);
    transcript_hash_input.extend_from_slice(&sig_a.to_bytes());
    transcript_hash_input.extend_from_slice(&m2_bytes);
    transcript_hash_input.extend_from_slice(&sig_b.to_bytes());
    let transcript_hash: [u8; 32] = Sha256::digest(&transcript_hash_input).into();
    let hkdf = Hkdf::<Sha256>::new(Some(&transcript_hash), shared_bytes);
    let mut root = [0u8; 32];
    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    hkdf.expand(b"cw-root", &mut root).map_err(|_| Error::Crypto)?;
    hkdf.expand(b"cw-chain-i2r", &mut i2r).map_err(|_| Error::Crypto)?;
    hkdf.expand(b"cw-chain-r2i", &mut r2i).map_err(|_| Error::Crypto)?;

    let keys = SessionKeys {
        root_key: root,
        initiator_chain: i2r,
        responder_chain: r2i,
        local_dh_secret: local_secret,
        peer_dh_public: peer_public,
    };
    root.zeroize();
    i2r.zeroize();
    r2i.zeroize();
    Ok(HandshakeResult { keys, transcript_hash })
}

