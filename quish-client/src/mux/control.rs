use super::{
    HANDSHAKE, Method, Options, Runtime,
    wire::{self, Reply, Request, Status},
};
use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;
use tokio::{net::UnixStream, time::timeout};

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Control {
    /// List local masters by opaque generation ID, without checking host trust.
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
        let resolved = crate::resolve_target(raw, &cfg);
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
    let keys = match selector.map(Selector::key).transpose()?.flatten() {
        Some(key) => vec![key],
        None => runtime.ids()?,
    };
    for key in keys {
        let Some(s) = status(&runtime, &key).await? else {
            continue;
        };
        if selector
            .and_then(|s| s.id.as_ref())
            .is_some_and(|id| id != &s.id)
        {
            continue;
        }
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
                if selector.is_some() {
                    ensure!(!s.draining, "master draining");
                    return Ok(());
                }
            }
            Control::Stop(_) | Control::Exit(_) => {
                let request = if matches!(action, Control::Stop(_)) {
                    Request::Stop(s.id)
                } else {
                    Request::Exit(s.id)
                };
                let mut socket: UnixStream =
                    runtime.connect(&key).await?.context("master disappeared")?;
                wire::send(&mut socket, &request).await?;
                ensure!(
                    matches!(wire::recv(&mut socket).await?, Reply::Ok),
                    "master generation changed"
                );
                return Ok(());
            }
        }
    }
    ensure!(selector.is_none(), "no matching master");
    Ok(())
}
