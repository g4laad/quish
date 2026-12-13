//! Uploads need both an explicit end record (Quinn implicitly finishes dropped
//! senders) and clean FIN. Pipe EOF alone likewise never authorizes publication.
use std::io::{self, Read, Write};

use quish_proto::{ChannelMessage, MAX_FRAME_LEN};

#[derive(Default)]
pub(crate) struct Input {
    bytes: u64,
    ended: bool,
}

impl Input {
    /// Empty Data is legal on the wire, but zero length is reserved on the pipe.
    pub(crate) fn push(&mut self, msg: ChannelMessage) -> io::Result<Option<Vec<u8>>> {
        if self.ended {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match msg {
            ChannelMessage::Data(data) => {
                self.bytes += data.len() as u64;
                Ok((!data.is_empty()).then_some(data))
            }
            ChannelMessage::UploadEnd { bytes } if bytes == self.bytes => {
                self.ended = true;
                Ok(None)
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    pub(crate) fn finish(self) -> io::Result<u64> {
        self.ended
            .then_some(self.bytes)
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }

    /// Only after validated FIN and all preceding pipe writes have completed.
    pub(crate) fn commit(self) -> io::Result<[u8; 12]> {
        let mut record = [0; 12];
        record[4..].copy_from_slice(&self.finish()?.to_be_bytes());
        Ok(record)
    }
}

/// Worker → helper: nonempty u32-length-prefixed chunks, then zero + u64
/// total, all big endian. Validate independently on the identity side of IPC.
pub(crate) fn receive(mut pipe: impl Read, mut file: impl Write) -> io::Result<()> {
    let mut total = 0u64;
    let mut buf = [0u8; MAX_FRAME_LEN];
    loop {
        let mut header = [0; 4];
        pipe.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 {
            let mut count = [0; 8];
            pipe.read_exact(&mut count)?;
            if u64::from_be_bytes(count) != total
                || io::copy(&mut pipe.take(1), &mut io::sink())? != 0
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return crate::session::flush_writer(&mut file);
        }
        let chunk = buf.get_mut(..len).ok_or(io::ErrorKind::InvalidData)?;
        pipe.read_exact(chunk)?;
        file.write_all(chunk)?;
        total += len as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_requires_exact_terminal_commit() {
        let mut input = Input::default();
        input.push(ChannelMessage::Data(b"abc".to_vec())).unwrap();
        input.push(ChannelMessage::UploadEnd { bytes: 3 }).unwrap();
        let mut pipe = b"\0\0\0\x03abc".to_vec();
        pipe.extend(input.commit().unwrap());
        for cut in 0..pipe.len() {
            assert!(receive(&pipe[..cut], io::sink()).is_err());
        }
        let mut file = Vec::new();
        receive(&pipe[..], &mut file).unwrap();
        assert_eq!(file, b"abc");
        assert!(receive(&pipe[..], &mut [0u8; 2][..]).is_err());
        pipe.push(1);
        assert!(receive(&pipe[..], io::sink()).is_err());
        pipe.pop();
        *pipe.last_mut().unwrap() = 2;
        assert!(receive(&pipe[..], io::sink()).is_err());
    }
}
