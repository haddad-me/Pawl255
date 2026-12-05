# CipherWire

CipherWire is an asynchronous, peer-to-peer, end-to-end encrypted (E2EE) messaging project written in Rust. It demonstrates how a secure transport can be built over raw TCP using the following primitives:

- Ed25519 for mutual identity authentication
- X25519 for ephemeral Diffie-Hellman key exchange
- HKDF-SHA256 for key derivation
- HMAC-SHA256 for the symmetric message ratchet
- ChaCha20-Poly1305 for authenticated encryption
- Tokio for asynchronous networking

The network observer can see frame lengths and timing, but not message plaintext. The protocol also detects modified headers, modified ciphertext, replayed packets, and out-of-order delivery.

## Features

- Two-message mutually authenticated handshake
- Transcript-bound Ed25519 signatures
- Forward-secret per-message symmetric ratchets
- 64-bit monotonic message counters
- Replay detection
- 32-message skipped-key window for out-of-order delivery
- Header and ciphertext authentication with ChaCha20-Poly1305
- Periodic X25519 DH ratchet every 10 messages
- Length-prefixed binary framing with a 64 KiB frame limit
- In-process adversarial security tests

## Requirements

- Rust and Cargo
- Windows PowerShell or another terminal
- Two terminals for the network demo

Check the Rust installation:

```powershell
rustc --version
cargo --version
```

## Build

From the project directory:

```powershell
cargo build
```

## Run the Tests

Run all unit and adversarial security tests:

```powershell
cargo test
```

The tests cover:

1. A valid mutual handshake and bidirectional chat
2. Ephemeral key substitution by an active attacker
3. Replay attacks
4. Header AAD tampering
5. Ciphertext tampering
6. Out-of-order delivery within the skipped-key window

## Run the Chat Demo

The demo currently uses fixed development identities and communicates on `127.0.0.1:2555`.

Open the first terminal and start the Bob/responder:

```powershell
cargo run -- --server
```

Open a second terminal and start the Alice/client:

```powershell
cargo run -- --client
```

The client sends `hello from Alice`. The server authenticates the session, decrypts the message, and prints:

```text
Received: hello from Alice
```

Run the program without arguments to show the available commands:

```powershell
cargo run
```

## Run the Benchmark

The benchmark performs an in-process handshake and sends 10,000 encrypted 1 KiB messages:

```powershell
cargo run -- --benchmark
```

Example result from one Windows run:

| Metric | Result |
| --- | --- |
| Handshake latency | 17,974 us |
| Symmetric AEAD throughput | 1,543 messages/second |
| Symmetric AEAD bandwidth | 1.58 MB/second |
| Wire framing | 57 fixed body bytes plus a 4-byte length prefix |

Your benchmark values will vary depending on CPU and build mode.

## Project Structure

```text
src/
  main.rs             CLI demo and benchmark
  lib.rs              Public module exports
  error.rs            Protocol and cryptographic errors
  framing.rs          Length-prefixed async TCP framing
  identity.rs         Ed25519 identity helpers
  handshake.rs        Mutual authenticated key exchange
  ratchet.rs          Symmetric ratchet, AEAD, and DH helpers
  session.rs          High-level encrypted channel API
  tests/
    security_tests.rs Adversarial test suite
```

## Protocol Overview

1. Alice generates an ephemeral X25519 key and sends a signed `ClientHello`.
2. Bob verifies Alice's pinned identity and returns a signed `ServerHello`.
3. Bob and Alice perform X25519 Diffie-Hellman.
4. HKDF derives one root key and two directional chain keys.
5. Each message derives a unique message key using HMAC-SHA256.
6. ChaCha20-Poly1305 encrypts the payload and authenticates the frame metadata.
7. Every 10th message performs an additional ephemeral DH ratchet step.
8. A close frame securely notifies the peer of session termination.

## Security Scope

CipherWire is an educational protocol implementation and should not replace a reviewed production protocol such as MLS or Signal for real-world deployment. It assumes endpoint software and private keys remain trusted. The demo identity provisioning is not persistent and should be replaced with proper key storage and out-of-band identity verification before production use.
