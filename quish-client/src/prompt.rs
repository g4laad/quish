//! Questions on the controlling terminal, so piped stdin stays untouched.
//!
//! Waiting for an answer is an ordinary future: a timeout or Ctrl-C drops it,
//! and the process can exit although nobody has pressed Enter.

use std::{
    fs::File,
    io::{self, Write},
};

use anyhow::{Context, ensure};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// Whose login a question is for. With a jump host there are two.
#[derive(Default)]
pub(crate) struct Asker {
    host: Option<String>,
    ignores_environment: bool,
}

impl Asker {
    pub(crate) const ONLY: Self = Self {
        host: None,
        ignores_environment: false,
    };

    /// The environment variables are for the target. A password for it must never
    /// reach the server in between.
    pub(crate) fn jump_host(host: &str) -> Self {
        Self {
            host: Some(host.to_owned()),
            ignores_environment: true,
        }
    }

    pub(crate) fn through_jump(host: &str) -> Self {
        Self {
            host: Some(host.to_owned()),
            ignores_environment: false,
        }
    }

    /// An answer from an environment variable.
    pub(crate) fn variable(&self, name: &str) -> Option<String> {
        if self.ignores_environment {
            return None;
        }
        std::env::var(name).ok()
    }

    /// Say which server a question is about, if that is not clear.
    pub(crate) fn name(&self, question: &str) -> String {
        match &self.host {
            Some(host) => format!("{host}: {question}"),
            None => question.to_owned(),
        }
    }
}

struct Terminal {
    tty: File,
    waiting: bool,
    /// Settings to restore after hiding an answer.
    original: Option<Termios>,
}

impl Terminal {
    fn open() -> io::Result<Self> {
        Ok(Self {
            tty: File::options().read(true).write(true).open("/dev/tty")?,
            waiting: false,
            original: None,
        })
    }

    /// Stop echo. The terminal still edits the line and turns Ctrl-C into a
    /// signal, but must not suspend or kill us before we restore it.
    fn hide(&mut self) -> io::Result<()> {
        let original = tcgetattr(&self.tty)?;
        let mut hidden = original.clone();
        hidden.local_modes.remove(LocalModes::ECHO);
        hidden.local_modes.insert(LocalModes::ECHONL);
        // Zero disables a control character on Linux.
        hidden.special_codes[SpecialCodeIndex::VQUIT] = 0;
        hidden.special_codes[SpecialCodeIndex::VSUSP] = 0;
        self.original = Some(original);
        tcsetattr(&self.tty, OptionalActions::Now, &hidden)?;
        Ok(())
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
        if let Some(original) = &self.original {
            let _ = tcsetattr(&self.tty, OptionalActions::Now, original);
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

pub(crate) fn has_terminal() -> bool {
    Terminal::open().is_ok()
}

/// Ask for a password or code, showing what is typed only if `echo` is set.
pub(crate) async fn ask(question: &str, echo: bool) -> anyhow::Result<Zeroizing<String>> {
    let mut terminal = Terminal::open().context("no terminal to ask on")?;
    if !echo {
        terminal.hide().context("hiding typed input")?;
    }
    write!(terminal.tty, "{}", crate::terminal::printable(question))?;
    let mut line = terminal.answer().await?;
    ensure!(!line.is_empty(), "no answer");
    while matches!(line.last(), Some(b'\r' | b'\n')) {
        line.pop();
    }
    // On invalid UTF-8 the error must not carry the secret.
    std::str::from_utf8(&line).context("the answer is not UTF-8")?;
    Ok(Zeroizing::new(String::from_utf8(std::mem::take(
        &mut line,
    ))?))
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
