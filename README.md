# Pawl255

Pawl255 is a Rust implementation of an asynchronous, peer-to-peer, end-to-end encrypted messaging protocol over raw TCP. It combines mutually authenticated Ed25519 identities, ephemeral X25519 Diffie-Hellman, transcript-bound HKDF-SHA256 derivation, HMAC-SHA256 symmetric ratcheting, and ChaCha20-Poly1305 authenticated encryption.

Pawl255 is designed as a transparent cryptographic engineering and adversarial-testing project. It is educational code, not a substitute for a formally reviewed production protocol.

## Architecture

```text
                    Alice (Initiator)                         Bob (Responder)
                           |                                         |
                           |  0. Validate pinned Bob Ed25519 key     |
                           |                                         |
                     Generate ephemeral x_A, X_A                     |
                     Generate nonce N_A                            |
                           |                                         |
                           | 1. ClientHello (161 B)                  |
                           | ver | id_A | X_A | N_A | Sig_A         |
                           |---------------------------------------->|
                           |                                         | Validate pinned Alice key
                           |                                         | Verify Sig_A over
                           |                                         | PAWL255-v1-INIT || M1
                           |                                         |
                           |                                         | Generate x_B, X_B, N_B
                           |                                         |
                           | 2. ServerHello (161 B)                  |
                           | ver | id_B | X_B | N_B | Sig_B         |
                           |<----------------------------------------|
                           |                                         |
                           | Verify Sig_B over:                      |
                           | PAWL255-v1-RESP || M1 || Sig_A || M2   |
                           |                                         |
                           | Z = X25519(x_A, X_B)                    |
                           | Z = X25519(x_B, X_A)                    |
                           |                                         |
                           | H_tr = SHA256(M1 || Sig_A || M2 || Sig_B)
                           | PRK = HKDF-SHA256(salt=H_tr, ikm=Z)     |
                           |                                         |
                           | RootKey, CK_A2B, CK_B2A                 |
                           |                                         |
                           | Data: per-message HMAC-SHA256 chain     |
                           | Counter || HMAC key || ChaCha20-Poly1305|
                           | Every 10th message: fresh DH + HKDF PCS |
                           |                                         |
                           |<============ full duplex TCP ===========>|
                           |                                         |
                           | Authenticated CloseNotify                |
                           |<---------------------------------------->|
```

## Cryptographic properties

| Property | Construction | Guarantee |
|---|---|---|
| Confidentiality | HKDF-derived 256-bit ratchet keys plus ChaCha20-Poly1305 | Network observers cannot recover plaintext |
| Integrity / AAD binding | Poly1305 tag over ciphertext and 42-byte frame AAD | Any ciphertext, counter, flag, frame-type, or ratchet-key modification is rejected |
| Mutual authentication | Pinned Ed25519 public identities; strict signature verification | Alice and Bob verify both long-term identities over domain-separated transcript signatures |
| Forward secrecy | HMAC-SHA256 chain advances and old chain/message keys are zeroized | Recording old traffic does not expose it after ratchet advancement |
| Post-compromise security | Ephemeral X25519 rotation with HKDF root-chain derivation every 10 messages | Fresh DH randomness provides session healing after a state compromise |
| Replay resistance | Monotonic 64-bit counters plus exact-counter replay set | Re-injected authenticated frames are rejected |
| Reorder resistance | 32-entry skipped-key window | A frame within the window can be decrypted out of order |

### Wire protocol

Frames use a 4-byte big-endian payload length:

```text
+----------------------+-----------------------+---------------------------+
| Length (4 B, BE)     | Frame Type (1 B)      | Frame Body                |
+----------------------+-----------------------+---------------------------+
```

| Frame | Body |
|---|---|
| `ClientHello` `0x01` | 97-byte payload plus 64-byte Ed25519 signature |
| `ServerHello` `0x02` | 97-byte payload plus 64-byte Ed25519 signature |
| `DataMessage` `0x03` | counter 8 B, flags 1 B, ratchet public key 32 B, ciphertext N B, tag 16 B |
| `CloseNotify` `0x04` | counter 8 B, flags 1 B, ratchet public key 32 B, empty ciphertext, tag 16 B |

The fixed DataMessage body is 57 bytes. The 4-byte length and 1-byte frame type add 5 bytes, for exact fixed wire overhead of 62 bytes:

```text
wire size = 62 + plaintext length
```

Maximum frame size: 64 KiB.

## Repository layout

```text
Cargo.toml
src/
  main.rs             Full-duplex chat and benchmark CLI
  lib.rs              Public module exports
  error.rs            Typed protocol and cryptographic errors
  framing.rs          Length-prefixed async Tokio framing
  identity.rs         Ed25519 identities and fingerprints
  handshake.rs        Mutual transcript-bound handshake
  ratchet.rs          HMAC chain, AEAD, replay window, DH derivation
  session.rs          High-level encrypted channel
  tests/
    security_tests.rs Adversarial tests
README.md
```

## Requirements

- Rust and Cargo
- Windows PowerShell or another terminal
- For live chat: two terminals on the same machine

Verify the toolchain:

```powershell
rustc --version
cargo --version
```

## Build

```powershell
cargo build
```

Run all validation targets:

```powershell
cargo check
cargo test
cargo build --release
```

## Run the adversarial tests

```powershell
cargo test
```

The suite contains seven tests:

1. Valid mutual handshake and bidirectional chat
2. Ephemeral X25519 key substitution/MITM rejection
3. Replay rejection
4. Header AAD tampering rejection
5. Ciphertext tampering rejection
6. Out-of-order delivery within the 32-frame window
7. Wrong pinned Ed25519 identity rejection

## Live full-duplex chat and telemetry

The demo uses fixed development identities and listens on `127.0.0.1:2555`.

Terminal 1, Bob/responder:

```powershell
cargo run -- --server
```

Terminal 2, Alice/initiator:

```powershell
cargo run -- --client
```

Both terminals accept stdin and incoming network frames concurrently. Type normally to encrypt and send a line. Send `/quit` in either terminal to emit an authenticated `CloseNotify` and exit.

The terminal prints structured protocol state:

```text
[HANDSHAKE] Peer Ed25519 fingerprint verified | Transcript SHA-256 prefix | keys derived
[RATCHET-SYM] Message #N | ChaCha20-Poly1305 | payload/framing size
[RATCHET-DH] Ephemeral X25519 key rotation + HKDF root-key step
[SECURITY] Rejected frame or authenticated session termination
```

## Release benchmark

Run the 500-iteration warmup, 1,000 handshake samples, 10,000-message payload tests, and X25519/HKDF rotation measurement with:

```powershell
cargo run --release -- --benchmark
```

### Measured release results

Captured on Windows in this repository's release build.

#### Mutual handshake

| Metric | Result |
|---|---:|
| Average latency | 598.07 µs |
| p99 latency | 2529.40 µs |

#### Symmetric ratchet and AEAD

| Payload | Messages | Messages/sec | MB/sec |
|---|---:|---:|---:|
| 64 B | 10,000 | 79,094.03 | 5.06 |
| 1 KiB | 10,000 | 63,339.41 | 64.86 |
| 16 KiB | 10,000 | 15,476.02 | 253.56 |

#### DH ratchet step

| Metric | Result |
|---|---:|
| Average X25519 + HKDF rotation | 104.62 µs |

#### Wire framing

| Component | Bytes |
|---|---:|
| Payload-independent body | 57 |
| Length prefix + frame type | 5 |
| Exact fixed overhead | 62 |
| Formula | 62 + payload length |

Benchmark numbers vary by CPU, Windows scheduling, and build environment.

## Security scope

Pawl255 assumes endpoints and private execution environments are trusted. The network adversary may observe, delay, reorder, replay, or modify TCP data. Production deployment additionally requires persistent identity provisioning, verified out-of-band key fingerprints, key-storage isolation, careful epoch synchronization, and formal protocol review.
