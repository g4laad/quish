//! PAM password backend; service name `quish` (see `dist/pam.d`). The functions
//! that call PAM need root and block. Modules can crash or change their process, so
//! the server calls them only in helper processes.

use std::ffi::OsString;
use std::net::IpAddr;

use pam_client::{Context, ConversationHandler, Flag, conv_mock, conv_null};
use zeroize::Zeroizing;

use crate::{AuthBackend, ConnInfo, Credentials, Decision, Verdict};

/// PAM service name; maps to `/etc/pam.d/quish`.
const SERVICE: &str = "quish";

/// Tell modules such as `pam_access` where the login comes from. Without it they
/// treat a remote login as local. The terminal does not exist yet, so name it like
/// OpenSSH does. `pam_systemd` knows this name, and otherwise takes shells and
/// commands for background jobs.
fn context<C: ConversationHandler>(
    username: Option<&str>,
    peer: IpAddr,
    conversation: C,
) -> pam_client::Result<Context<C>> {
    let mut ctx = Context::new(SERVICE, username, conversation)?;
    ctx.set_rhost(Some(&peer.to_canonical().to_string()))?;
    ctx.set_tty(Some("ssh"))?;
    Ok(ctx)
}

/// Runs [`check_login`] with this name, password and address in another process.
pub type PasswordCheck = fn(String, Zeroizing<String>, IpAddr) -> Decision;

/// Authenticates `Password` credentials against PAM.
#[derive(Debug)]
pub struct PamBackend {
    check: PasswordCheck,
}

impl PamBackend {
    pub fn new(check: PasswordCheck) -> Self {
        Self { check }
    }
}

#[async_trait::async_trait]
impl AuthBackend for PamBackend {
    fn name(&self) -> &'static str {
        "pam"
    }

    fn supports(&self, creds: &Credentials) -> bool {
        matches!(creds, Credentials::Password { .. })
    }

    async fn authenticate(&self, conn: &ConnInfo, creds: &Credentials) -> Verdict {
        let Credentials::Password { username, password } = creds else {
            return Verdict::Deny;
        };
        let peer = conn.peer_addr.ip();
        if (self.check)(username.clone(), password.clone(), peer).await {
            // PAM authenticated the name we passed in.
            Verdict::Allow {
                user: username.clone(),
                expires_at: None,
            }
        } else {
            Verdict::Deny
        }
    }
}

/// Whether PAM lets `username` log in from `peer`: the password, then the account
/// stage (expiry, `pam_access`, `pam_nologin` and similar). Without a password,
/// another method has verified the user and only the account stage runs.
pub fn check_login(username: &str, peer: IpAddr, password: Option<&str>) -> anyhow::Result<()> {
    let Some(password) = password else {
        let mut ctx = context(Some(username), peer, conv_null::Conversation::new())?;
        return Ok(ctx.acct_mgmt(Flag::NONE)?);
    };
    // pam_client keeps a copy of the password that it may not wipe.
    let conversation = conv_mock::Conversation::with_credentials(username, password);
    let mut ctx = context(None, peer, conversation)?;
    // Policies often allow empty passwords for local logins (`nullok`).
    // Like OpenSSH, never accept one from the network.
    let flags = Flag::DISALLOW_NULL_AUTHTOK;
    ctx.authenticate(flags)?;
    Ok(ctx.acct_mgmt(flags)?)
}

/// Run `session` inside a PAM login session for an authenticated user, passing
/// the environment set by the modules (`XDG_RUNTIME_DIR`, …). Like OpenSSH,
/// refuse the login if the account or session stage fails: limits such as
/// `maxlogins` are enforced by failing the session stage.
///
/// Modules change the calling process (`pam_limits`, `pam_loginuid`), and
/// `pam_limits` forbids multithreaded callers. Call this only from a
/// single-threaded process dedicated to this one session.
pub fn with_session<T>(
    username: &str,
    peer: IpAddr,
    session: impl FnOnce(Vec<(OsString, OsString)>) -> T,
) -> anyhow::Result<T> {
    let mut ctx = context(Some(username), peer, conv_null::Conversation::new())?;
    ctx.acct_mgmt(Flag::NONE)?;
    let open = ctx
        .open_session(Flag::NONE)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // Dropping `open` closes the session and deletes the credentials.
    Ok(session(open.envlist().into()))
}
