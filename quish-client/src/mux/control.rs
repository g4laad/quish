use super::{
    HANDSHAKE, Method, Options, Runtime,
    wire::{self, Reply, Request, Status},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream};
use std::{path::PathBuf, time::Duration};
use tokio::time::timeout;

const DISCOVERY_PROBE: Duration = Duration::from_millis(500);
const PARALLEL_PROBES: usize = 32;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Control {
    /// List local masters by opaque generation ID, without checking host trust.
    /// Masters that do not answer, or only speak to another version, have no ID.
    List,
    /// Show local status. Succeeds only for a ready master.
    Check(Selector),
    /// Refuse new invocations and drain existing work.
    Stop(Selector),
    /// Revoke this login immediately, including active work.
    Exit(Selector),
}
#[derive(Debug, clap::Args)]
pub(crate) struct Selector {
    #[arg(required_unless_present = "id", conflicts_with = "id")]
    target: Option<String>,
    /// Generation from `quish control list`; bypass target and identity resolution.
    #[arg(long)]
    id: Option<String>,
    #[arg(short, long)]
    identity: Option<PathBuf>,
    #[arg(long)]
    oidc_profile: Option<String>,
}
impl Selector {
    fn key(&self) -> Result<Option<String>> {
        let Some(target) = &self.target else {
            return Ok(None);
        };
        let raw = crate::parse_target(target)?;
        let cfg = crate::config::load()?;
        let options = Options::default().resolve(&raw.host, &cfg);
        let resolved = crate::resolve_target(raw, &cfg)?;
        let identity = match &self.identity {
            Some(path) => Some(path.clone()),
            None => resolved
                .identity
                .as_deref()
                .map(crate::config::expand_tilde)
                .transpose()?,
        };
        let method = Method::select(
            identity.as_deref(),
            self.oidc_profile.clone().or(options.oidc_profile),
        )?;
        Ok(Some(method.id(&resolved.target)?))
    }
}
impl Control {
    pub(crate) fn run(self) -> Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(timeout_control(self))
    }
}
async fn timeout_control(action: Control) -> Result<()> {
    timeout(HANDSHAKE, execute(action))
        .await
        .context("local control timeout")?
}
async fn status(runtime: &Runtime, key: &str) -> Result<Option<Status>> {
    let Some(mut socket) = runtime.connect(key).await? else {
        return Ok(None);
    };
    wire::send(&mut socket, &Request::Check).await?;
    let Reply::Status(status) = wire::recv(&mut socket).await? else {
        bail!("master rejected status request")
    };
    ensure!(
        status.id.len() == 64 && status.id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid master ID"
    );
    Ok(Some(status))
}
async fn execute(action: Control) -> Result<()> {
    let runtime = Runtime::open()?;
    let selector = match &action {
        Control::List => None,
        Control::Check(s) | Control::Exit(s) | Control::Stop(s) => Some(s),
    };
    if let Some(key) = selector.map(Selector::key).transpose()?.flatten() {
        let s = status(&runtime, &key)
            .await?
            .context("no matching master")?;
        return apply(&action, &runtime, &key, s).await;
    }

    // A starter binds before authentication and may not accept for minutes.
    // Probe independently so it cannot consume the command's entire deadline.
    let keys = runtime.ids()?;
    let mut probes = stream::iter(&keys)
        .map(|key| {
            let probe = status(&runtime, key);
            async move { (key, timeout(DISCOVERY_PROBE, probe).await) }
        })
        .buffer_unordered(PARALLEL_PROBES);
    while let Some((key, result)) = probes.next().await {
        let problem = match result {
            Ok(Ok(Some(s))) => {
                if selector
                    .and_then(|s| s.id.as_ref())
                    .is_none_or(|id| *id == s.id)
                {
                    apply(&action, &runtime, key, s).await?;
                    if selector.is_some() {
                        return Ok(());
                    }
                }
                continue;
            }
            Ok(Ok(None)) => continue,
            Err(_) => "not answering: still logging in, or stuck",
            Ok(Err(error)) => {
                tracing::debug!(%error, "unavailable master during discovery");
                "from another quish version"
            }
        };
        // It has no ID that we could show, but its process can be ended.
        if selector.is_none()
            && let Ok(Ok(Some(socket))) = timeout(DISCOVERY_PROBE, runtime.connect(key)).await
            && let Some(pid) = socket.peer_cred()?.pid()
        {
            println!("unavailable pid={pid} ({problem})");
        }
    }
    ensure!(selector.is_none(), "no matching master");
    Ok(())
}

async fn apply(action: &Control, runtime: &Runtime, key: &str, s: Status) -> Result<()> {
    match action {
        Control::List | Control::Check(_) => {
            println!(
                "{} pid={} age={}s active={} idle={} draining={}",
                s.id,
                s.pid,
                s.age.as_secs(),
                s.active,
                s.idle
                    .map_or_else(|| "-".into(), |d| format!("{}s", d.as_secs())),
                s.draining
            );
            if matches!(action, Control::Check(_)) {
                ensure!(!s.draining, "master draining");
            }
        }
        Control::Stop(_) | Control::Exit(_) => {
            let request = if matches!(action, Control::Stop(_)) {
                Request::Stop(s.id)
            } else {
                Request::Exit(s.id)
            };
            let mut socket = runtime.connect(key).await?.context("master disappeared")?;
            wire::send(&mut socket, &request).await?;
            ensure!(
                matches!(wire::recv(&mut socket).await?, Reply::Ok),
                "master generation changed"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::Permissions, os::unix::fs::PermissionsExt, process::Command};

    #[tokio::test]
    async fn startup_does_not_hide_ready_master() -> Result<()> {
        let id = "a".repeat(64);
        // Keep XDG_RUNTIME_DIR and captured list output private to this test.
        if std::env::var_os("QUISH_CONTROL_TEST").is_none() {
            let root = tempfile::tempdir_in("/tmp")?;
            std::fs::set_permissions(root.path(), Permissions::from_mode(0o700))?;
            let output = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "mux::control::tests::startup_does_not_hide_ready_master",
                    "--nocapture",
                ])
                .env_clear()
                .env("QUISH_CONTROL_TEST", "1")
                .env("XDG_RUNTIME_DIR", root.path())
                .output()?;
            assert!(output.status.success(), "{output:?}");
            let list = String::from_utf8(output.stdout)?;
            assert!(list.contains(&format!("{id} pid=42 ")), "{list}");
            for problem in ["not answering", "another quish version"] {
                let lines = list.lines().filter(|line| line.contains(problem));
                let [line] = lines.collect::<Vec<_>>()[..] else {
                    panic!("{problem}: {list}");
                };
                assert!(line.starts_with("unavailable pid="), "{line}");
            }
            return Ok(());
        }

        let runtime = Runtime::open()?;
        let bind = |id: String| {
            let lock = runtime.try_lock(&id)?.context("lock taken")?;
            runtime.bind(&id, lock)
        };
        let _starting = bind("0".repeat(64))?;
        let ready = bind("1".repeat(64))?;
        // An unknown request makes any version hang up.
        let other = bind("2".repeat(64))?;
        let foreign = async {
            loop {
                drop(other.accept().await?);
            }
            #[expect(unreachable_code, reason = "sets the error type")]
            Ok::<(), anyhow::Error>(())
        };
        let master = async {
            let reply = Reply::Status(Status {
                id: id.clone(),
                pid: 42,
                age: Duration::ZERO,
                active: 0,
                idle: None,
                draining: false,
            });
            for _ in 0..2 {
                let mut socket = ready.accept().await?;
                assert!(matches!(wire::recv(&mut socket).await?, Request::Check));
                wire::send(&mut socket, &reply).await?;
            }
            let mut socket = ready.accept().await?;
            assert!(matches!(wire::recv(&mut socket).await?, Request::Exit(g) if g == id));
            wire::send(&mut socket, &Reply::Ok).await
        };
        let controls = async {
            timeout_control(Control::List).await?;
            timeout_control(Control::Exit(Selector {
                target: None,
                id: Some(id.clone()),
                identity: None,
                oidc_profile: None,
            }))
            .await
        };
        timeout(Duration::from_secs(3), async {
            tokio::select! {
                result = foreign => result,
                result = async { tokio::try_join!(master, controls) } => result.map(drop),
            }
        })
        .await??;
        Ok(())
    }
}
