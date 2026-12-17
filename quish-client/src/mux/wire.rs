use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

pub(super) type Token = [u8; 32];
pub(super) const MAX: usize = 64 * 1024;
const VERSION: u8 = 1;

#[derive(Serialize, Deserialize)]
pub(super) enum Request {
    Attach(String),
    Channel(Token),
    Check,
    Stop(String),
    Exit(String),
}
#[derive(Serialize, Deserialize)]
pub(super) enum Reply {
    Attached(Token, Duration),
    Status(Status),
    Untrusted,
    Refused,
    Ok,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Status {
    pub id: String,
    pub pid: u32,
    pub age: Duration,
    pub active: usize,
    pub idle: Option<Duration>,
    pub draining: bool,
}

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let body = postcard::to_stdvec(&(VERSION, value))?;
    ensure!(body.len() <= MAX, "local frame too large");
    Ok(body)
}
pub(super) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    let ((version, value), rest): ((u8, T), _) = postcard::take_from_bytes(body)?;
    ensure!(
        version == VERSION && rest.is_empty(),
        "incompatible local protocol"
    );
    Ok(value)
}
pub(super) async fn send(socket: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    write(socket, &encode(value)?).await
}
pub(super) async fn write(socket: &mut UnixStream, body: &[u8]) -> Result<()> {
    ensure!(body.len() <= MAX, "local frame too large");
    socket.write_u32(body.len() as u32).await?;
    socket.write_all(body).await?;
    Ok(())
}
pub(super) async fn recv<T: DeserializeOwned>(socket: &mut UnixStream) -> Result<T> {
    let len = socket.read_u32().await? as usize;
    ensure!(len <= MAX, "local frame too large");
    let mut body = Zeroizing::new(vec![0; len]);
    socket.read_exact(&mut body).await?;
    decode(&body)
}
