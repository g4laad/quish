use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use crate::terminal::notice;

const INTERVAL: Duration = Duration::from_millis(200);

pub(super) struct Progress {
    enabled: bool,
    last_draw: Option<Instant>,
    started: Instant,
    operation: &'static str,
    path: String,
    size: Option<u64>,
    bytes: u64,
    tree: Option<Instant>,
    files: u64,
    total: u64,
    pub(super) awaiting_publication: bool,
}

impl Progress {
    pub(super) fn new(quiet: bool) -> Self {
        Self {
            enabled: !quiet && io::stderr().is_terminal(),
            last_draw: None,
            started: Instant::now(),
            operation: "",
            path: String::new(),
            size: None,
            bytes: 0,
            tree: None,
            files: 0,
            total: 0,
            awaiting_publication: false,
        }
    }

    pub(super) fn start_tree(&mut self) {
        self.tree = Some(Instant::now());
    }

    pub(super) fn start(&mut self, operation: &'static str, path: &str, size: Option<u64>) {
        self.operation = operation;
        path.clone_into(&mut self.path);
        self.size = size;
        self.bytes = 0;
        self.started = Instant::now();
        self.advance(0);
    }

    pub(super) fn advance(&mut self, bytes: usize) {
        if !self.enabled {
            return;
        }
        self.bytes += bytes as u64;
        if self.last_draw.is_some_and(|last| last.elapsed() < INTERVAL) {
            return;
        }
        self.last_draw = Some(Instant::now());
        let mut out = io::stderr().lock();
        let _ = write!(out, "\r\x1b[2K{} ", self.operation);
        stats(&mut out, self.bytes, self.started, self.size);
    }

    pub(super) fn clear(&mut self) {
        if self.last_draw.take().is_some() {
            let _ = write!(io::stderr(), "\r\x1b[2K");
        }
    }

    pub(super) fn cancelled(&mut self) {
        self.clear();
        if self.awaiting_publication {
            notice(format_args!(
                "cancelled; upload outcome unknown for {:?}; check the destination before retrying",
                self.path
            ));
        } else {
            notice(format_args!("copy cancelled"));
        }
    }

    pub(super) fn file_done(&mut self) {
        if !self.enabled {
            return;
        }
        self.clear();
        self.files += 1;
        self.total += self.bytes;
        let mut out = io::stderr().lock();
        let _ = write!(out, "{} {:?} complete: ", self.operation, self.path);
        stats(&mut out, self.bytes, self.started, self.size);
        let _ = writeln!(out);
    }

    pub(super) fn done(&mut self) {
        if let Some(started) = self.tree {
            if self.enabled {
                let mut out = io::stderr().lock();
                let _ = write!(out, "tree complete: {} files, ", self.files);
                stats(&mut out, self.total, started, None);
                let _ = writeln!(out);
            }
        } else {
            self.file_done();
        }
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
