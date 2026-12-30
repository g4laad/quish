//! One root helper process per PAM decision about a login.
//!
//! PAM modules run inside the process that calls them. One that crashes, hangs or
//! corrupts memory therefore costs only its own login, not the monitor with its
//! sessions and host key. The helper is still root, because modules such as
//! `pam_unix` need that, so this is no protection against a hostile module.
//!
//! Over a socketpair, the helper receives one [`Query`] and answers whether PAM
//! allows that login. Anything else, such as an early end, refuses it.

use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tokio_seqpacket::UnixSeqpacket;
use zeroize::Zeroizing;

use super::login;
use crate::ipc::{self, Recv};

/// Shorter than the worker's limit for an attempt, so that the client gets a normal
/// refusal, and than the monitor's, so that no attempt counts as stuck in PAM.
#[cfg(feature = "pam")]
const PAM_TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Serialize, Deserialize)]
struct Query<'a> {
    user: &'a str,
    peer: IpAddr,
    /// `None` asks only for the account stage: another method verified the user.
    password: Option<&'a str>,
}

/// Whether PAM accepts this password and the account.
#[cfg(feature = "pam")]
pub(super) async fn password(user: String, password: Zeroizing<String>, peer: IpAddr) -> bool {
    let query = Query {
        user: &user,
        peer,
        password: Some(&password),
    };
    let started = tokio::time::Instant::now();
    // Don't log the name: people type passwords into that field.
    let allowed = ask(helper_command(), &query, PAM_TIMEOUT)
        .await
        .inspect_err(|error| tracing::warn!(%error, "cannot check a password"))
        .unwrap_or(false);
    let elapsed = started.elapsed();
    if !allowed && elapsed > crate::FAIL_DELAY.password {
        tracing::warn!(
            ?elapsed,
            "PAM took so long to refuse a password that clients can tell it from others; reduce \
             the delay of pam_faildelay in the files that /etc/pam.d/quish includes, or \
             FAIL_DELAY in /etc/login.defs"
        );
    }
    allowed
}

/// Fails if PAM refuses an account that logs in without a password.
#[cfg(feature = "pam")]
pub(super) async fn account(user: &str, peer: IpAddr) -> Result<()> {
    let query = Query {
        user,
        peer,
        password: None,
    };
    let allowed = ask(helper_command(), &query, PAM_TIMEOUT).await?;
    anyhow::ensure!(allowed, "PAM refused the account");
    Ok(())
}

#[cfg(feature = "pam")]
fn helper_command() -> Command {
    let mut cmd = super::sessions::own_program("--internal-check-login");
    cmd.env_clear();
    for key in ["PATH", "RUST_LOG"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    if let Some(limit) = crate::nofile::original() {
        cmd.env(ipc::ENV_SESS_NOFILE, limit.to_string());
    }
    cmd
}

/// Kills the helper if the monitor stops before PAM has decided.
struct Helper(Option<Child>);

impl Drop for Helper {
    fn drop(&mut self) {
        if let Some(child) = &self.0 {
            login::kill(child);
        }
    }
}

async fn ask(mut helper: Command, query: &Query<'_>, limit: Duration) -> Result<bool> {
    let (ours, theirs) = UnixSeqpacket::pair().context("login check socket")?;
    {
        let mut buf = Zeroizing::new(vec![0; ipc::IPC_CAP]);
        let packet = postcard::to_slice(query, &mut buf).context("encode login check")?;
        // Queue it first, so that the helper never has to wait for it.
        ours.send(packet).await.context("send login check")?;
    }
    let child = helper
        .stdin(OwnedFd::from(theirs))
        .process_group(0)
        .spawn()
        .context("spawn login check")?;
    // It still holds the helper's end, whose closing reports an early end.
    drop(helper);
    let mut child = Helper(Some(child));
    let answer = timeout(limit, ipc::ctrl_recv::<bool>(&ours)).await;
    let child = child.0.take().expect("taken only here");
    if answer.is_err() {
        login::kill(&child);
    }
    // Its exit must not delay the answer.
    tokio::spawn(async move {
        if let Err(error) = login::reap(child, limit).await {
            tracing::warn!(%error, "cannot reap a login check");
        }
    });
    match answer {
        Ok(Ok(Recv::Msg(allowed, _))) => Ok(allowed),
        Ok(_) => bail!("a PAM module crashed or ended the login check"),
        Err(_) => bail!("PAM took too long to check a login"),
    }
}

/// `--internal-check-login` entry.
#[cfg(feature = "pam")]
pub(crate) fn run_check_helper() -> Result<()> {
    use std::io::{Read, Write};

    crate::nofile::restore()?;
    let mut control = std::fs::File::from(login::take_control()?);
    let allowed = {
        let mut packet = Zeroizing::new(vec![0; ipc::IPC_CAP]);
        let length = control.read(&mut packet).context("read login check")?;
        let query: Query = postcard::from_bytes(&packet[..length]).context("decode login check")?;
        let result = quish_auth::pam::check_login(query.user, query.peer, query.password);
        if let (Err(error), None) = (&result, query.password) {
            tracing::warn!(%error, "PAM account check");
        }
        result.is_ok()
    };
    control.write_all(&postcard::to_stdvec(&allowed)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;

    const LIMIT: Duration = Duration::from_secs(5);

    /// Ask a stand-in that answers on its standard input, like the helper.
    async fn answer(script: &str, limit: Duration) -> (Result<bool>, String) {
        let (mut output, writer) = std::io::pipe().unwrap();
        let mut helper = Command::new("/bin/sh");
        helper.args(["-c", script]).stdout(writer);
        let query = Query {
            user: "alice",
            peer: "192.0.2.1".parse().unwrap(),
            password: Some("s3cret"),
        };
        let answer = timeout(LIMIT, ask(helper, &query, limit)).await.unwrap();
        // Ends once every process of the helper is gone.
        let text = tokio::task::spawn_blocking(move || {
            let mut text = String::new();
            output.read_to_string(&mut text).map(|_| text)
        });
        let text = timeout(LIMIT, text).await.unwrap().unwrap().unwrap();
        (answer, text)
    }

    #[tokio::test]
    async fn only_a_clear_yes_allows_a_login() {
        // Closing a socket with an unread packet would reset it.
        let after_reading = async |script| {
            let script = format!("dd bs=65536 count=1 >/dev/null 2>&1; {script}");
            answer(&script, LIMIT).await.0
        };
        assert!(after_reading(r"printf '\001' >&0").await.unwrap());
        assert!(!after_reading(r"printf '\000' >&0").await.unwrap());
        for script in [
            "exit 0",
            "kill -SEGV $$",
            r"printf '\002' >&0",
            r"printf '\001\001' >&0",
        ] {
            assert!(after_reading(script).await.is_err(), "{script}");
        }
        assert!(answer("exit 0", LIMIT).await.0.is_err());
    }

    #[tokio::test]
    async fn hanging_module_is_killed_with_its_children() {
        let limit = Duration::from_millis(100);
        let (failed, _) = answer("sleep 60; exit 0", limit).await;
        assert!(failed.unwrap_err().to_string().contains("too long"));
    }

    #[tokio::test]
    async fn password_travels_only_in_the_packet() {
        let script = "tr '\\0' ' ' </proc/$$/cmdline; tr '\\0' ' ' </proc/$$/environ; \
                      echo; dd bs=65536 count=1 2>/dev/null | tail -c 6";
        let (_, text) = answer(script, LIMIT).await;
        let (visible, packet) = text.split_once('\n').unwrap();
        assert!(!visible.contains("s3cret"), "{visible}");
        assert_eq!(packet, "s3cret");
    }

    #[tokio::test]
    async fn abandoned_check_kills_its_helper() {
        let limit = Duration::from_millis(100);
        let (mut output, writer) = std::io::pipe().unwrap();
        let mut helper = Command::new("/bin/sh");
        helper.args(["-c", "sleep 60; exit 0"]).stdout(writer);
        let query = Query {
            user: "alice",
            peer: "192.0.2.1".parse().unwrap(),
            password: None,
        };
        assert!(timeout(limit, ask(helper, &query, LIMIT)).await.is_err());
        let read = tokio::task::spawn_blocking(move || output.read_to_end(&mut Vec::new()));
        timeout(LIMIT, read).await.unwrap().unwrap().unwrap();
    }
}
