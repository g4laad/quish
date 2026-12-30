//! The SSH agent protocol (draft-ietf-sshm-ssh-agent), only to find one key and to
//! sign with it.

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use quish_auth::pubkey::{PublicKey, Unsigned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

/// The limit of OpenSSH's own client and agent.
const MAX_REPLY: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);

/// An agent that holds this key.
pub(crate) struct Agent {
    socket: PathBuf,
    key: PublicKey,
}

impl Agent {
    /// Look for `key` in the agent of `SSH_AUTH_SOCK`.
    pub(crate) async fn with_key(key: &PublicKey) -> Result<Self> {
        let socket = std::env::var_os("SSH_AUTH_SOCK")
            .filter(|socket| !socket.is_empty())
            .context("no SSH agent: SSH_AUTH_SOCK is not set")?;
        Self::at(socket.into(), key, TIMEOUT).await
    }

    async fn at(socket: PathBuf, key: &PublicKey, limit: Duration) -> Result<Self> {
        let agent = Self {
            socket,
            key: key.clone(),
        };
        let listing = async { exchange(&mut agent.connect().await?, &[REQUEST_IDENTITIES]).await };
        let reply = timeout(limit, listing)
            .await
            .context("the SSH agent does not answer")??;
        ensure!(
            lists(&reply, &key.to_wire()?).context("invalid reply from the SSH agent")?,
            "the SSH agent does not hold this {} key; add it with ssh-add, \
             if your agent supports this type",
            key.algorithm()
        );
        Ok(agent)
    }

    async fn connect(&self) -> Result<UnixStream> {
        UnixStream::connect(&self.socket)
            .await
            .with_context(|| format!("no SSH agent at {}", self.socket.display()))
    }

    /// Let the agent sign a login. A person may have to confirm this, so it can
    /// take any time.
    pub(crate) async fn prove(&self, user: &str, binding: &[u8; 32]) -> Result<String> {
        self.sign(self.key.unsigned(user, binding)?).await
    }

    async fn sign(&self, unsigned: Unsigned<'_>) -> Result<String> {
        let mut request = vec![SIGN_REQUEST];
        for part in [&self.key.to_wire()?, unsigned.message()] {
            request.extend_from_slice(&(part.len() as u32).to_be_bytes());
            request.extend_from_slice(part);
        }
        // No flags: they only select a hash for RSA.
        request.extend_from_slice(&[0; 4]);
        let mut stream = timeout(TIMEOUT, self.connect())
            .await
            .context("the SSH agent does not answer")??;
        let reply = exchange(&mut stream, &request).await?;
        ensure!(reply != [FAILURE], "the SSH agent refused to sign");
        let signature = signature(&reply).context("invalid reply from the SSH agent")?;
        unsigned
            .with_wire_signature(signature)
            .context("invalid signature from the SSH agent")
    }
}

/// Send one request and return the body of its reply, which starts with its type.
async fn exchange(stream: &mut UnixStream, request: &[u8]) -> Result<Vec<u8>> {
    let exchange = async {
        stream.write_u32(request.len() as u32).await?;
        stream.write_all(request).await?;
        let len = stream.read_u32().await? as usize;
        if len > MAX_REPLY {
            bail!("the reply is too long");
        }
        let mut reply = vec![0; len];
        stream.read_exact(&mut reply).await?;
        Ok(reply)
    };
    exchange.await.context("talking to the SSH agent")
}

/// Whether the agent lists this key, or `None` if the reply is malformed.
fn lists(reply: &[u8], key: &[u8]) -> Option<bool> {
    let (&IDENTITIES_ANSWER, rest) = reply.split_first()? else {
        return None;
    };
    let (count, mut rest) = rest.split_first_chunk()?;
    let mut found = false;
    for _ in 0..u32::from_be_bytes(*count) {
        found |= string(&mut rest)? == key;
        let _comment = string(&mut rest)?;
    }
    rest.is_empty().then_some(found)
}

fn signature(reply: &[u8]) -> Option<&[u8]> {
    let (&SIGN_RESPONSE, mut rest) = reply.split_first()? else {
        return None;
    };
    let signature = string(&mut rest)?;
    rest.is_empty().then_some(signature)
}

/// Take a string with a length prefix off the front.
fn string<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk()?;
    let (string, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    *bytes = rest;
    Some(string)
}

#[cfg(test)]
mod tests;
