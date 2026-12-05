use pawl255::{
    error::Error,
    handshake::{client_handshake, server_handshake, HandshakeResult},
    identity::Identity,
    ratchet::{
        dh_ratchet_keys, ratchet_decrypt, ratchet_encrypt, DH_RATCHET_INTERVAL,
        SymmetricRatchet,
    },
    session::EncryptedChannel,
};
use std::env;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader, duplex};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

const SERVER_ADDRESS: &str = "127.0.0.1:2555";

fn print_usage() {
    println!("Pawl255");
    println!("  --server                 Listen on {SERVER_ADDRESS}");
    println!("  --client                 Connect to {SERVER_ADDRESS}");
    println!("  --benchmark              Run release benchmarks");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match env::args().nth(1).as_deref() {
        Some("--server") => run_server().await?,
        Some("--client") => run_client().await?,
        Some("--benchmark") => benchmark().await?,
        _ => print_usage(),
    }
    Ok(())
}

fn transcript_prefix(hash: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(&hash[..8]))
}

fn print_handshake(role: &str, peer: &Identity, hash: &[u8; 32]) {
    println!(
        "[HANDSHAKE] {} Ed25519 fingerprint verified: {} | Transcript SHA-256: {} | Root & directional chain keys derived",
        role,
        peer.fingerprint(),
        transcript_prefix(hash)
    );
}

async fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let bob = Identity::from_bytes(&[1u8; 32]);
    let alice = Identity::from_bytes(&[2u8; 32]);
    let listener = TcpListener::bind(SERVER_ADDRESS).await?;
    println!("[HANDSHAKE] Bob listening on {SERVER_ADDRESS}");
    let (socket, peer) = listener.accept().await?;
    println!("[HANDSHAKE] TCP connection accepted from {peer}");
    let (mut reader, mut writer) = socket.into_split();
    let result = match server_handshake(&mut reader, &mut writer, &bob, &alice.public_key()).await {
        Ok(result) => result,
        Err(error) => {
            println!("[SECURITY] Handshake rejected: {error}");
            return Ok(());
        }
    };
    print_handshake("Bob", &alice, &result.transcript_hash);
    interactive_chat(result, false, &mut reader, &mut writer).await
}

async fn run_client() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::from_bytes(&[2u8; 32]);
    let bob = Identity::from_bytes(&[1u8; 32]);
    let mut socket = TcpStream::connect(SERVER_ADDRESS).await?;
    let (mut reader, mut writer) = socket.split();
    let result = match client_handshake(&mut reader, &mut writer, &alice, &bob.public_key()).await {
        Ok(result) => result,
        Err(error) => {
            println!("[SECURITY] Handshake rejected: {error}");
            return Ok(());
        }
    };
    print_handshake("Alice", &bob, &result.transcript_hash);
    interactive_chat(result, true, &mut reader, &mut writer).await
}

async fn interactive_chat<R, W>(
    result: HandshakeResult,
    initiator: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), Box<dyn std::error::Error>>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut channel = EncryptedChannel::from_keys(result.keys, initiator);
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();

    loop {
        tokio::select! {
            line = stdin.next_line() => {
                match line? {
                    Some(line) if line == "/quit" => {
                        channel.close(writer).await?;
                        println!("[SECURITY] Session terminated locally with authenticated CloseNotify");
                        break;
                    }
                    Some(line) => {
                        let counter = channel.send_msg(reader, writer, line.as_bytes()).await?;
                        println!("[RATCHET-SYM] Message #{} sent | ChaCha20-Poly1305 | payload {} B + 57 B framing overhead | previous message/chain key zeroized", counter + 1, line.len());
                        if (counter + 1) % DH_RATCHET_INTERVAL == 0 {
                            println!("[RATCHET-DH] Every 10th message: ephemeral X25519 key rotation and HKDF root-key step (Self-healing / Post-Compromise Security)");
                        }
                    }
                    None => {
                        channel.close(writer).await?;
                        println!("[SECURITY] stdin closed; authenticated CloseNotify sent");
                        break;
                    }
                }
            }
            received = channel.recv_msg(reader, writer) => {
                match received {
                    Ok(plaintext) => {
                        let counter = channel.last_received_counter();
                        println!(
                            "[RATCHET-SYM] Message #{} received/decrypted | ChaCha20-Poly1305 | payload {} B + 57 B framing overhead | previous message/chain key zeroized",
                            counter + 1,
                            plaintext.len()
                        );
                        if (counter + 1) % DH_RATCHET_INTERVAL == 0 {
                            println!("[RATCHET-DH] Every 10th message: ephemeral X25519 key rotation and HKDF root-key step (Self-healing / Post-Compromise Security)");
                        }
                        println!("Peer: {}", String::from_utf8_lossy(&plaintext));
                    }
                    Err(Error::Closed) => {
                        println!("[SECURITY] Remote authenticated CloseNotify received | session terminated");
                        break;
                    }
                    Err(error) => {
                        println!("[SECURITY] Rejected frame: {error}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn percentile_99(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    let index = ((samples.len() as f64 * 0.99).ceil() as usize).saturating_sub(1).min(samples.len() - 1);
    samples[index]
}

async fn benchmark() -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..500 {
        benchmark_one_handshake().await?;
    }

    let mut handshake_samples = Vec::with_capacity(1_000);
    for _ in 0..1_000 {
        let start = Instant::now();
        benchmark_one_handshake().await?;
        handshake_samples.push(start.elapsed());
    }
    handshake_samples.sort_unstable();
    let average = handshake_samples.iter().sum::<Duration>() / handshake_samples.len() as u32;
    let p99 = percentile_99(handshake_samples);

    println!("# Pawl255 Release Benchmark");
    println!();
    println!("## Mutual Handshake");
    println!("| Metric | Result |");
    println!("|---|---:|");
    println!("| Average latency | {:.2} µs |", average.as_secs_f64() * 1_000_000.0);
    println!("| p99 latency | {:.2} µs |", p99.as_secs_f64() * 1_000_000.0);

    println!();
    println!("## Symmetric Ratchet + ChaCha20-Poly1305");
    println!("| Payload | Messages | Messages/sec | MB/sec |");
    println!("|---|---:|---:|---:|");
    for payload_size in [64usize, 1024, 16 * 1024] {
        let payload = vec![0u8; payload_size];
        let mut sender = SymmetricRatchet::new([7u8; 32]);
        let mut receiver = SymmetricRatchet::new([7u8; 32]);
        let start = Instant::now();
        for _ in 0..10_000 {
            let (send_key, counter) = sender.next_send_key();
            let (ciphertext, tag) =
                ratchet_encrypt(&send_key, counter, 0x03, 0, &[0u8; 32], &payload)?;
            let receive_key = receiver.receive_key(counter)?;
            let plaintext =
                ratchet_decrypt(&receive_key, counter, 0x03, 0, &[0u8; 32], &ciphertext, &tag)?;
            if plaintext.len() != payload_size {
                return Err(Error::AeadFailure.into());
            }
        }
        let elapsed = start.elapsed();
        let seconds = elapsed.as_secs_f64();
        let messages_per_second = 10_000.0 / seconds;
        let mb_per_second = (10_000.0 * payload_size as f64 / 1_000_000.0) / seconds;
        let label = if payload_size == 1024 { "1 KiB" } else if payload_size == 64 { "64 B" } else { "16 KiB" };
        println!("| {label} | 10,000 | {messages_per_second:.2} | {mb_per_second:.2} |");
    }

    let dh_samples = dh_overhead_us(1_000);
    let dh_average = dh_samples.iter().sum::<f64>() / dh_samples.len() as f64;
    println!();
    println!("## DH Ratchet Step");
    println!("| Metric | Result |");
    println!("|---|---:|");
    println!("| Average X25519 + HKDF rotation | {dh_average:.2} µs |");

    println!();
    println!("## Wire Framing");
    println!("| Component | Bytes |");
    println!("|---|---:|");
    println!("| Payload-independent body | 57 |");
    println!("| Length prefix + frame type | 5 |");
    println!("| Exact fixed overhead | 62 |");
    println!("| Formula | 62 + payload length |");
    Ok(())
}

async fn benchmark_one_handshake() -> Result<(), Error> {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_public = alice.public_key();
    let bob_public = bob.public_key();
    let (alice_socket, bob_socket) = duplex(4096);
    let (mut alice_reader, mut alice_writer) = tokio::io::split(alice_socket);
    let (mut bob_reader, mut bob_writer) = tokio::io::split(bob_socket);

    let alice_task = tokio::spawn(async move {
        client_handshake(&mut alice_reader, &mut alice_writer, &alice, &bob_public).await
    });
    let bob_result = server_handshake(&mut bob_reader, &mut bob_writer, &bob, &alice_public).await?;
    let alice_result = alice_task.await.map_err(|_| Error::Crypto)??;
    if bob_result.transcript_hash != alice_result.transcript_hash {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn dh_overhead_us(iterations: usize) -> Vec<f64> {
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let local = StaticSecret::random_from_rng(&mut rand::rngs::OsRng);
        let remote = PublicKey::from(&StaticSecret::random_from_rng(&mut rand::rngs::OsRng));
        let shared = local.diffie_hellman(&remote);
        let _ = dh_ratchet_keys(&[3u8; 32], shared.as_bytes(), true);
        samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    samples
}
