use cipherwire::handshake::{client_handshake, server_handshake};
use cipherwire::identity::Identity;
use cipherwire::session::EncryptedChannel;
use std::env;
use std::time::Instant;
use tokio::io::duplex;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--benchmark") => benchmark().await?,
        Some("--server") => run_server().await?,
        Some("--client") => run_client().await?,
        _ => print_usage(),
    }
    Ok(())
}

fn print_usage() {
    println!("CipherWire");
    println!("  --server                 Listen on 127.0.0.1:2555");
    println!("  --client                 Connect to 127.0.0.1:2555");
    println!("  --benchmark              Run in-process benchmark");
}

async fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let bob = Identity::from_bytes(&[1u8; 32]);
    let alice = Identity::from_bytes(&[2u8; 32]);
    println!("Bob fingerprint: {}", bob.fingerprint());
    let listener = TcpListener::bind("127.0.0.1:2555").await?;
    let (mut socket, _) = listener.accept().await?;
    let (mut reader, mut writer) = socket.split();
    let result = server_handshake(&mut reader, &mut writer, &bob, &alice.public_key()).await?;
    let mut channel = EncryptedChannel::from_keys(result.keys, false);
    let plaintext = channel.recv_msg(&mut reader, &mut writer).await?;
    println!("Received: {}", String::from_utf8_lossy(&plaintext));
    Ok(())
}

async fn run_client() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::from_bytes(&[2u8; 32]);
    let bob = Identity::from_bytes(&[1u8; 32]);
    println!("Alice fingerprint: {}", alice.fingerprint());
    let mut socket = TcpStream::connect("127.0.0.1:2555").await?;
    let (mut reader, mut writer) = socket.split();
    let result = client_handshake(&mut reader, &mut writer, &alice, &bob.public_key()).await?;
    let mut channel = EncryptedChannel::from_keys(result.keys, true);
    channel.send_msg(&mut reader, &mut writer, b"hello from Alice").await?;
    Ok(())
}

async fn benchmark() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_pk = alice.public_key();
    let bob_pk = bob.public_key();
    let (a, b) = duplex(1024 * 1024);
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let handshake_start = Instant::now();
    let bob_task = tokio::spawn(async move {
        let result = server_handshake(&mut br, &mut bw, &bob, &alice_pk).await?;
        let mut channel = EncryptedChannel::from_keys(result.keys, false);
        for _ in 0..10_000 {
            channel.recv_msg(&mut br, &mut bw).await?;
        }
        Ok::<(), cipherwire::Error>(())
    });
    let alice_result = client_handshake(&mut ar, &mut aw, &alice, &bob_pk).await?;
    let handshake_us = handshake_start.elapsed().as_micros();

    let mut alice_channel = EncryptedChannel::from_keys(alice_result.keys, true);
    let payload = vec![0u8; 1024];
    let transport_start = Instant::now();
    for _ in 0..10_000 {
        alice_channel.send_msg(&mut ar, &mut aw, &payload).await?;
    }
    bob_task.await??;
    let elapsed = transport_start.elapsed();
    let seconds = elapsed.as_secs_f64();
    let messages_per_second = 10_000.0 / seconds;
    let mb_per_second = (10_000.0 * 1024.0 / 1_000_000.0) / seconds;
    println!("Handshake latency: {} us", handshake_us);
    println!("Symmetric AEAD: {:.0} msg/s, {:.2} MB/s", messages_per_second, mb_per_second);
    println!("Wire framing overhead: 57 bytes + 4-byte length prefix");
    Ok(())
}
