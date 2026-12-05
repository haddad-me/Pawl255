use crate::{
    error::Error,
    framing::{read_frame, write_frame, Frame},
    handshake::SessionKeys,
    ratchet::{
        dh_ratchet_keys, ratchet_decrypt, ratchet_encrypt, RootKey, SymmetricRatchet,
        DH_RATCHET_INTERVAL,
    },
};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

pub const DATA_MESSAGE: u8 = 0x03;
pub const CLOSE_NOTIFY: u8 = 0x04;

/// A bidirectional encrypted channel combining two independent symmetric ratchets,
/// an X25519 DH state, and replay tracking for one established session.
pub struct EncryptedChannel {
    sending: SymmetricRatchet,
    receiving: SymmetricRatchet,
    root_key: RootKey,
    local_dh_secret: StaticSecret,
    peer_dh_public: PublicKey,
    initiator: bool,
    last_received_counter: u64,
}

impl EncryptedChannel {
    /// Creates send and receive ratchet directions from an authenticated handshake.
    /// Root, chain, and ephemeral secret fields remain sensitive and are zeroized on drop.
    pub fn from_keys(keys: SessionKeys, initiator: bool) -> Self {
        let sending_chain = if initiator { keys.initiator_chain } else { keys.responder_chain };
        let receiving_chain = if initiator { keys.responder_chain } else { keys.initiator_chain };
        Self {
            sending: SymmetricRatchet::new(sending_chain),
            receiving: SymmetricRatchet::new(receiving_chain),
            root_key: RootKey::from_bytes(keys.root_key),
            local_dh_secret: keys.local_dh_secret,
            peer_dh_public: keys.peer_dh_public,
            initiator,
            last_received_counter: 0,
        }
    }

    /// Returns the most recently authenticated inbound 64-bit message sequence.
    pub fn last_received_counter(&self) -> u64 {
        self.last_received_counter
    }

    /// Encrypts plaintext into a frame, advances the send ratchet, and every 10th
    /// message rotates the ephemeral DH key with authenticated header binding.
    pub async fn send_msg<R, W>(&mut self, _reader: &mut R, writer: &mut W, plaintext: &[u8]) -> Result<u64, Error>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let (message_key, counter) = self.sending.next_send_key();
        let mut ratchet_pk = [0u8; 32];
        let rotate = (counter + 1) % DH_RATCHET_INTERVAL == 0;
        let mut new_secret = None;
        if rotate {
            let secret = StaticSecret::random_from_rng(&mut OsRng);
            let public = PublicKey::from(&secret);
            ratchet_pk.copy_from_slice(public.as_bytes());
            new_secret = Some(secret);
        }
        let (ciphertext, tag) = ratchet_encrypt(&message_key, counter, DATA_MESSAGE, 0, &ratchet_pk, plaintext)?;
        let mut body = Vec::with_capacity(57 + plaintext.len());
        body.extend_from_slice(&counter.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&ratchet_pk);
        body.extend_from_slice(&ciphertext);
        body.extend_from_slice(&tag);
        write_frame(writer, &Frame { frame_type: DATA_MESSAGE, body }).await?;

        if let Some(secret) = new_secret {
            let shared = secret.diffie_hellman(&self.peer_dh_public);
            let (root, i2r, r2i) =
                dh_ratchet_keys(self.root_key.as_bytes(), shared.as_bytes(), self.initiator)?;
            self.root_key = RootKey::from_bytes(root);
            if self.initiator {
                self.sending.set_chain_key(i2r);
                self.receiving.set_chain_key(r2i);
            } else {
                self.sending.set_chain_key(r2i);
                self.receiving.set_chain_key(i2r);
            }
            self.local_dh_secret = secret;
        }
        Ok(counter)
    }

    /// Receives and authenticates the next frame. Replayed, too-old, and AAD-tampered
    /// frames are rejected. Authenticated CloseNotify frames return `Error::Closed`.
    pub async fn recv_msg<R, W>(&mut self, reader: &mut R, _writer: &mut W) -> Result<Vec<u8>, Error>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let frame = read_frame(reader).await?;
        if frame.frame_type != DATA_MESSAGE && frame.frame_type != CLOSE_NOTIFY {
            return Err(Error::FrameTypeMismatch);
        }
        if frame.body.len() < 57 {
            return Err(Error::Malformed);
        }
        let counter = u64::from_be_bytes(frame.body[..8].try_into().map_err(|_| Error::Malformed)?);
        let flags = frame.body[8];
        let ratchet_pk: [u8; 32] = frame.body[9..41].try_into().map_err(|_| Error::Malformed)?;
        let ciphertext = &frame.body[41..frame.body.len() - 16];
        let tag: [u8; 16] = frame.body[frame.body.len() - 16..].try_into().map_err(|_| Error::Malformed)?;

        let message_key = self.receiving.receive_key(counter)?;
        let plaintext = ratchet_decrypt(
            &message_key,
            counter,
            frame.frame_type,
            flags,
            &ratchet_pk,
            ciphertext,
            &tag,
        )?;
        self.last_received_counter = counter;
        if frame.frame_type == CLOSE_NOTIFY {
            if !plaintext.is_empty() {
                return Err(Error::Malformed);
            }
            return Err(Error::Closed);
        }

        if ratchet_pk != [0u8; 32] {
            let peer_public = PublicKey::from(ratchet_pk);
            let shared = self.local_dh_secret.diffie_hellman(&peer_public);
            let (root, i2r, r2i) =
                dh_ratchet_keys(self.root_key.as_bytes(), shared.as_bytes(), self.initiator)?;
            self.root_key = RootKey::from_bytes(root);
            if self.initiator {
                self.sending.set_chain_key(i2r);
                self.receiving.set_chain_key(r2i);
            } else {
                self.sending.set_chain_key(r2i);
                self.receiving.set_chain_key(i2r);
            }
            self.peer_dh_public = peer_public;
        }
        Ok(plaintext)
    }

    /// Sends an authenticated, replay-resistant close notification and advances the ratchet.
    pub async fn close<W: tokio::io::AsyncWrite + Unpin>(&mut self, writer: &mut W) -> Result<(), Error> {
        let (message_key, counter) = self.sending.next_send_key();
        let ratchet_pk = [0u8; 32];
        let (ciphertext, tag) = ratchet_encrypt(&message_key, counter, CLOSE_NOTIFY, 0, &ratchet_pk, &[])?;
        let mut body = Vec::with_capacity(57);
        body.extend_from_slice(&counter.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&ratchet_pk);
        body.extend_from_slice(&ciphertext);
        body.extend_from_slice(&tag);
        debug_assert!(ciphertext.is_empty());
        write_frame(writer, &Frame { frame_type: CLOSE_NOTIFY, body }).await
    }
}

