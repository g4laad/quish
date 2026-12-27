//! Questions on the controlling terminal, so piped stdin stays untouched.
//!
//! Waiting for an answer is an ordinary future: a timeout or Ctrl-C drops it,
//! and the process can exit although nobody has pressed Enter.

use std::{
    fs::File,
    io::{self, Write},
};

use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// Ctrl-C before the session started. The process exits with status 130.
#[derive(Debug)]
pub(crate) struct Interrupted;

impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted")
    }
}

/// Run a step before the session handles signals itself. Once Tokio has caught
/// SIGINT it no longer ends the process, so every such step needs this.
pub(crate) async fn interruptible<T>(
    step: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::select! {
        biased;
        result = step => result,
        signal = tokio::signal::ctrl_c() => {
            signal?;
            Err(anyhow::Error::msg(Interrupted))
        }
    }
}

struct Terminal {
    tty: File,
    waiting: bool,
}

impl Terminal {
    fn open() -> io::Result<Self> {
        Ok(Self {
            tty: File::options().read(true).write(true).open("/dev/tty")?,
            waiting: false,
        })
    }

    /// One line with its newline, or less at EOF.
    async fn answer(&mut self) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut tty = self.tty.try_clone()?;
        let (tx, rx) = oneshot::channel();
        self.waiting = true;
        // Not `spawn_blocking`: the runtime would wait for this read at exit.
        std::thread::spawn(move || {
            let _ = tx.send(read_line(&mut tty));
        });
        let line = rx.await.map_err(io::Error::other)?;
        self.waiting = false;
        line
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // Without an answer, the cursor is still behind the question.
        if self.waiting {
            let _ = writeln!(self.tty);
        }
    }
}

/// A terminal returns at most one line per read, so lines typed ahead stay
/// queued for the next question.
fn read_line(tty: &mut impl io::Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut chunk = Zeroizing::new([0; 4096]);
    let mut line = Zeroizing::new(Vec::with_capacity(chunk.len()));
    while !line.ends_with(b"\n")
        && let Some(data) = crate::read_chunk(tty, &mut chunk[..])?
    {
        line.extend_from_slice(data);
    }
    Ok(line)
}

/// Ask on the controlling terminal whether to trust an unknown host key
/// (ssh `StrictHostKeyChecking=ask`). Refuses (never auto-accepts) when no
/// terminal is available.
pub(crate) async fn accept_host(host: &str, fp: &str) -> bool {
    let Ok(mut terminal) = Terminal::open() else {
        eprintln!(
            "quish: host key for {host} is unknown and no terminal is available \
             to confirm it; refusing to connect"
        );
        return false;
    };
    let Ok(out) = terminal.tty.try_clone() else {
        return false;
    };
    decide(async || terminal.answer().await, out, host, fp).await
}

/// Interactive accept / abort / show-fingerprint loop, split from the terminal
/// I/O so it can be driven by tests. `yes` accepts and pins, `no` aborts,
/// `fingerprint` prints the SHA-256 and re-asks; EOF or a read error aborts.
async fn decide(
    mut answer: impl AsyncFnMut() -> io::Result<Zeroizing<Vec<u8>>>,
    mut w: impl Write,
    host: &str,
    fp: &str,
) -> bool {
    if writeln!(
        w,
        "The authenticity of host '{host}' can't be established.\n\
         Verify this certificate through an independent trusted channel:\n\
         SHA-256 fingerprint: {fp}"
    )
    .is_err()
    {
        return false;
    }
    loop {
        if write!(w, "Accept host key (yes/no/fingerprint)? ").is_err() || w.flush().is_err() {
            return false;
        }
        let line = match answer().await {
            Ok(line) if !line.is_empty() => line,
            _ => {
                let _ = writeln!(w, "\nHost key verification aborted.");
                return false;
            }
        };
        match line.trim_ascii().to_ascii_lowercase().as_slice() {
            b"yes" | b"y" => return true,
            b"no" | b"n" => {
                let _ = writeln!(w, "Host key verification aborted.");
                return false;
            }
            b"fingerprint" | b"fp" | b"f" => {
                let _ = writeln!(w, "SHA-256 fingerprint: {fp}");
            }
            _ => {
                let _ = writeln!(w, "Please type 'yes', 'no', or 'fingerprint'.");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Drive `decide` with in-memory lines, returning its verdict and everything
    // it printed so tests can assert on both.
    async fn run_decide(input: &[u8], fp: &str) -> (bool, String) {
        let mut out = Vec::new();
        let mut lines = input.split_inclusive(|&b| b == b'\n');
        let answer = async || Ok(Zeroizing::new(lines.next().unwrap_or_default().to_vec()));
        let accepted = decide(answer, &mut out, "host:443", fp).await;
        (accepted, String::from_utf8(out).unwrap())
    }

    #[tokio::test]
    async fn accepts_on_yes_or_y() {
        assert!(run_decide(b"yes\n", "aa:bb:cc").await.0);
        assert!(run_decide(b"y\n", "aa:bb:cc").await.0);
    }

    #[tokio::test]
    async fn aborts_on_no_or_n() {
        assert!(!run_decide(b"no\n", "aa:bb:cc").await.0);
        assert!(!run_decide(b"n\n", "aa:bb:cc").await.0);
    }

    #[tokio::test]
    async fn accepts_after_trimming_and_lowercasing() {
        assert!(run_decide(b"  YES \n", "aa:bb:cc").await.0);
    }

    #[tokio::test]
    async fn fingerprint_command_shows_fp_then_re_prompts_and_accepts() {
        let (accepted, out) = run_decide(b"fingerprint\nyes\n", "aa:bb:cc").await;
        assert!(accepted);
        assert!(out.contains("aa:bb:cc"), "fingerprint not displayed: {out}");
    }

    #[tokio::test]
    async fn fingerprint_aliases_show_fp() {
        for alias in [&b"f\nno\n"[..], &b"fp\nno\n"[..]] {
            let (accepted, out) = run_decide(alias, "aa:bb:cc").await;
            assert!(!accepted);
            assert!(out.contains("aa:bb:cc"), "alias did not display fp: {out}");
        }
    }

    #[tokio::test]
    async fn invalid_answer_re_prompts_without_accepting() {
        let (accepted, out) = run_decide(b"maybe\nno\n", "aa:bb:cc").await;
        assert!(!accepted);
        assert!(out.contains("Please type"), "no re-prompt hint: {out}");
    }

    #[tokio::test]
    async fn eof_aborts_without_accepting() {
        assert!(!run_decide(b"", "aa:bb:cc").await.0);
    }
}
