use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use crate::terminal::notice;

const INTERVAL: Duration = Duration::from_millis(200);

/// What a copy shows on a terminal. Shared by the files that are copied at once.
pub(super) struct Progress {
    enabled: bool,
    state: RefCell<State>,
}

#[derive(Default)]
struct State {
    last_draw: Option<Instant>,
    tree: Option<Tree>,
    /// Uploads that were sent, but whose result is not known yet.
    unconfirmed: BTreeSet<String>,
}

struct Tree {
    started: Instant,
    files: u64,
    /// Including those of unfinished files.
    bytes: u64,
}

/// One file of a copy.
pub(super) struct Transfer<'a> {
    progress: &'a Progress,
    operation: &'static str,
    path: &'a str,
    size: Option<u64>,
    started: Instant,
    bytes: u64,
}

impl Progress {
    pub(super) fn new(quiet: bool) -> Self {
        Self {
            enabled: !quiet && io::stderr().is_terminal(),
            state: RefCell::default(),
        }
    }

    pub(super) fn start_tree(&self) {
        self.state.borrow_mut().tree = Some(Tree {
            started: Instant::now(),
            files: 0,
            bytes: 0,
        });
    }

    pub(super) fn start<'a>(
        &'a self,
        operation: &'static str,
        path: &'a str,
        size: Option<u64>,
    ) -> Transfer<'a> {
        let mut transfer = Transfer {
            progress: self,
            operation,
            path,
            size,
            started: Instant::now(),
            bytes: 0,
        };
        transfer.advance(0);
        transfer
    }

    #[cfg(test)]
    pub(super) fn unconfirmed(&self) -> Vec<String> {
        self.state.borrow().unconfirmed.iter().cloned().collect()
    }

    /// Before anything else is written to the terminal.
    pub(super) fn clear(&self) {
        if self.state.borrow_mut().last_draw.take().is_some() {
            let _ = write!(io::stderr(), "\r\x1b[2K");
        }
    }

    pub(super) fn cancelled(&self) {
        self.clear();
        let unconfirmed = &self.state.borrow().unconfirmed;
        for path in unconfirmed {
            notice(format_args!(
                "cancelled; upload outcome unknown for {path:?}; check the destination before \
                 retrying"
            ));
        }
        if unconfirmed.is_empty() {
            notice(format_args!("copy cancelled"));
        }
    }

    /// The whole copy succeeded.
    pub(super) fn done(&self) {
        self.clear();
        if let Some(tree) = &self.state.borrow().tree
            && self.enabled
        {
            let mut out = io::stderr().lock();
            let _ = write!(out, "tree complete: {} files, ", tree.files);
            stats(&mut out, tree.bytes, tree.started, None);
            let _ = writeln!(out);
        }
    }
}

impl Transfer<'_> {
    pub(super) fn advance(&mut self, bytes: usize) {
        if !self.progress.enabled {
            return;
        }
        self.bytes += bytes as u64;
        let mut state = self.progress.state.borrow_mut();
        if let Some(tree) = &mut state.tree {
            tree.bytes += bytes as u64;
        }
        if state
            .last_draw
            .is_some_and(|last| last.elapsed() < INTERVAL)
        {
            return;
        }
        state.last_draw = Some(Instant::now());
        let mut out = io::stderr().lock();
        let _ = write!(out, "\r\x1b[2K{} ", self.operation);
        match &state.tree {
            Some(tree) => {
                let _ = write!(out, "{} files done, ", tree.files);
                stats(&mut out, tree.bytes, tree.started, None);
            }
            None => stats(&mut out, self.bytes, self.started, self.size),
        }
    }

    /// Everything was sent, so the server may publish the file even if we never
    /// hear of it.
    pub(super) fn unconfirmed(&self) {
        let mut state = self.progress.state.borrow_mut();
        state.unconfirmed.insert(self.path.to_owned());
    }

    pub(super) fn confirmed(&self) {
        self.progress
            .state
            .borrow_mut()
            .unconfirmed
            .remove(self.path);
    }

    pub(super) fn done(self) {
        if !self.progress.enabled {
            return;
        }
        self.progress.clear();
        if let Some(tree) = &mut self.progress.state.borrow_mut().tree {
            tree.files += 1;
        }
        let mut out = io::stderr().lock();
        let _ = write!(out, "{} {:?} complete: ", self.operation, self.path);
        stats(&mut out, self.bytes, self.started, self.size);
        let _ = writeln!(out);
    }
}

fn stats(out: &mut impl Write, bytes: u64, started: Instant, size: Option<u64>) {
    let seconds = started.elapsed().as_secs_f64();
    let rate = bytes as f64 / seconds.max(0.000_001);
    let _ = write!(out, "{bytes} B  {seconds:.2}s  {rate:.0} B/s");
    if let Some(size) = size.filter(|&n| n > 0 && bytes <= n) {
        let _ = write!(out, "  {}%", u128::from(bytes) * 100 / u128::from(size));
    }
}
