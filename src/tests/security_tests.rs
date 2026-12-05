use crate::{
    error::Error,
    framing::{write_frame, Frame},
    handshake::{client_handshake, server_handshake, CLIENT_HELLO},
    identity::Identity,
    ratchet::{ratchet_decrypt, ratchet_encrypt, SymmetricRatchet},
    session::{EncryptedChannel, DATA_MESSAGE},
};
use tokio::io::{duplex, AsyncReadExt};

#[tokio::test]
async fn test_valid_handshake_and_bidirectional_chat() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_pk = alice.public_key();
    let bob_pk = bob.public_key();
    let (alice_io, bob_io) = duplex(4096);

    let bob_task = tokio::spawn(async move {
        let (mut br, mut bw) = tokio::io::split(bob_io);
        server_handshake(&mut br, &mut bw, &bob, &alice_pk).await
    });
    let alice_task = tokio::spawn(async move {
        let (mut ar, mut aw) = tokio::io::split(alice_io);
        client_handshake(&mut ar, &mut aw, &alice, &bob_pk).await
    });

    let alice_result = alice_task.await.unwrap().unwrap();
    let bob_result = bob_task.await.unwrap().unwrap();
    assert_eq!(alice_result.transcript_hash, bob_result.transcript_hash);

    let mut alice_channel = EncryptedChannel::from_keys(alice_result.keys, true);
    let mut bob_channel = EncryptedChannel::from_keys(bob_result.keys, false);
    let (io_a, io_b) = duplex(4096);
    let (mut ar, mut aw) = tokio::io::split(io_a);
    let (mut br, mut bw) = tokio::io::split(io_b);

    alice_channel.send_msg(&mut ar, &mut aw, b"hello bob").await.unwrap();
    let plaintext = bob_channel.recv_msg(&mut br, &mut bw).await.unwrap();
    assert_eq!(plaintext, b"hello bob");

    bob_channel.send_msg(&mut br, &mut bw, b"hello alice").await.unwrap();
    let plaintext = alice_channel.recv_msg(&mut ar, &mut aw).await.unwrap();
    assert_eq!(plaintext, b"hello alice");
}

#[tokio::test]
async fn test_mitm_ephemeral_key_substitution_rejected() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let mitm = Identity::generate();
    let alice_pk = alice.public_key();
    let (proxy, server_io) = duplex(4096);

    let server_task = tokio::spawn(async move {
        let (mut sr, mut sw) = tokio::io::split(server_io);
        server_handshake(&mut sr, &mut sw, &bob, &alice_pk).await
    });

    let eph = x25519_dalek::PublicKey::from(
        &x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::OsRng),
    );
    let nonce = [7u8; 32];
    let mut m1 = [0u8; 97];
    m1[0] = 1;
    m1[1..33].copy_from_slice(&mitm.public_bytes());
    m1[33..65].copy_from_slice(eph.as_bytes());
    m1[65..97].copy_from_slice(&nonce);
    let sig = mitm.sign(&[b"PAWL255-v1-INIT".as_slice(), &m1].concat());
    let mut body = Vec::new();
    body.extend_from_slice(&m1);
    body.extend_from_slice(&sig.to_bytes());
    let (mut pr, mut pw) = tokio::io::split(proxy);
    write_frame(&mut pw, &Frame { frame_type: CLIENT_HELLO, body }).await.unwrap();

    let mut response = [0u8; 1];
    let _ = pr.read(&mut response).await;
    assert!(matches!(
        server_task.await.unwrap(),
        Err(Error::InvalidSignature) | Err(Error::InvalidIdentityKey)
    ));
}

#[tokio::test]
async fn test_wrong_pinned_identity_rejected() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let unexpected_bob = Identity::generate();
    let alice_pk = alice.public_key();
    let unexpected_bob_pk = unexpected_bob.public_key();
    let (alice_io, bob_io) = duplex(4096);

    let server_task = tokio::spawn(async move {
        let (mut br, mut bw) = tokio::io::split(bob_io);
        server_handshake(&mut br, &mut bw, &bob, &alice_pk).await
    });
    let alice_task = tokio::spawn(async move {
        let (mut ar, mut aw) = tokio::io::split(alice_io);
        client_handshake(&mut ar, &mut aw, &alice, &unexpected_bob_pk).await
    });

    assert!(matches!(
        alice_task.await.unwrap(),
        Err(Error::InvalidIdentityKey) | Err(Error::InvalidSignature)
    ));
    let _ = server_task.await;
}

#[test]
fn test_replay_attack_rejected() {
    let mut sender = SymmetricRatchet::new([4u8; 32]);
    let mut receiver = SymmetricRatchet::new([4u8; 32]);
    let (mk, counter) = sender.next_send_key();
    let ciphertext = ratchet_encrypt(&mk, counter, DATA_MESSAGE, 0, &[0u8; 32], b"replay").unwrap();
    let mk2 = receiver.receive_key(counter).unwrap();
    assert!(ratchet_decrypt(&mk2, counter, DATA_MESSAGE, 0, &[0u8; 32], &ciphertext.0, &ciphertext.1).is_ok());
    assert!(matches!(receiver.receive_key(counter), Err(Error::ReplayDetected)));
}

#[test]
fn test_header_aad_tampering_rejected() {
    let mut ratchet = SymmetricRatchet::new([9u8; 32]);
    let (mk, counter) = ratchet.next_send_key();
    let good_pk = [3u8; 32];
    let (ciphertext, tag) = ratchet_encrypt(&mk, counter, DATA_MESSAGE, 0, &good_pk, b"header").unwrap();
    let bad_pk = [4u8; 32];
    assert!(matches!(
        ratchet_decrypt(&mk, counter, DATA_MESSAGE, 0, &bad_pk, &ciphertext, &tag),
        Err(Error::AeadFailure)
    ));
}

#[test]
fn test_ciphertext_tampering_rejected() {
    let mut ratchet = SymmetricRatchet::new([8u8; 32]);
    let (mk, counter) = ratchet.next_send_key();
    let (mut ciphertext, tag) =
        ratchet_encrypt(&mk, counter, DATA_MESSAGE, 0, &[0u8; 32], b"ciphertext").unwrap();
    ciphertext[0] ^= 1;
    assert!(matches!(
        ratchet_decrypt(&mk, counter, DATA_MESSAGE, 0, &[0u8; 32], &ciphertext, &tag),
        Err(Error::AeadFailure)
    ));
}

#[test]
fn test_out_of_order_delivery_within_window() {
    let mut sender = SymmetricRatchet::new([6u8; 32]);
    let mut receiver = SymmetricRatchet::new([6u8; 32]);
    let mut ciphertexts = Vec::new();

    for plaintext in [b"zero".as_slice(), b"one".as_slice(), b"two".as_slice()] {
        let (mk, counter) = sender.next_send_key();
        ciphertexts.push((counter, ratchet_encrypt(&mk, counter, DATA_MESSAGE, 0, &[0u8; 32], plaintext).unwrap()));
    }

    let mk2 = receiver.receive_key(2).unwrap();
    let (_, (ciphertext, tag)) = &ciphertexts[2];
    assert_eq!(
        ratchet_decrypt(&mk2, 2, DATA_MESSAGE, 0, &[0u8; 32], ciphertext, tag).unwrap(),
        b"two"
    );
    let mk1 = receiver.receive_key(1).unwrap();
    let (_, (ciphertext, tag)) = &ciphertexts[1];
    assert_eq!(
        ratchet_decrypt(&mk1, 1, DATA_MESSAGE, 0, &[0u8; 32], ciphertext, tag).unwrap(),
        b"one"
    );
    assert!(matches!(receiver.receive_key(2), Err(Error::ReplayDetected)));
}
