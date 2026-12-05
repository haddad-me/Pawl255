use crate::error::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME_SIZE: u32 = 64 * 1024;

/// A decoded length-prefixed Pawl255 frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub frame_type: u8,
    pub body: Vec<u8>,
}

/// Reads one exact length-prefixed frame and rejects oversized or malformed lengths.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, Error> {
    let mut len_bytes = [0u8; 4];
    match reader.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(Error::Closed),
        Err(e) => return Err(Error::Io(e)),
    }
    let length = u32::from_be_bytes(len_bytes);
    if length < 1 || length > MAX_FRAME_SIZE {
        return Err(Error::InvalidFrameLength);
    }
    let mut encoded = vec![0u8; length as usize];
    reader.read_exact(&mut encoded).await?;
    Ok(Frame {
        frame_type: encoded[0],
        body: encoded[1..].to_vec(),
    })
}

/// Writes a complete frame with a 4-byte big-endian length prefix.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), Error> {
    let length = frame.body.len().checked_add(1).ok_or(Error::InvalidFrameLength)?;
    if length > MAX_FRAME_SIZE as usize {
        return Err(Error::InvalidFrameLength);
    }
    let mut encoded = Vec::with_capacity(length + 4);
    encoded.extend_from_slice(&(length as u32).to_be_bytes());
    encoded.push(frame.frame_type);
    encoded.extend_from_slice(&frame.body);
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

