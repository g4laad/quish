//! PAM password backend. Runs in the monitor (needs root); service name `quish`
//! (see `dist/pam.d/quish`). The blocking PAM C calls run on a `spawn_blocking`
//! thread so they never stall the async runtime.

use std::ffi::OsString;
use std::net::IpAddr;

use pam_client::{Context, ConversationHandler, Flag, conv_mock, conv_null};
use zeroize::Zeroizing;

use crate::{AuthBackend, ConnInfo, Credentials, Verdict};

/// PAM service name; maps to `/etc/pam.d/quish`.
const SERVICE: &str = "quish";

/// Tell modules such as `pam_access` where the login comes from. Without it they
/// treat a remote login as local.
fn context<C: ConversationHandler>(
    username: Option<&str>,
    peer: IpAddr,
    conversation: C,
) -> pam_client::Result<Context<C>> {
    let mut ctx = Context::new(SERVICE, username, conversation)?;
    ctx.set_rhost(Some(&peer.to_canonical().to_string()))?;
    Ok(ctx)
}

/// Authenticates `Password` credentials against PAM.
#[derive(Debug, Default)]
pub struct PamBackend;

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
        let username = username.clone();
        let password = Zeroizing::new(password.to_string());
        let peer = conn.peer_addr.ip();

        // PAM is blocking C; keep it off the reactor.
        let ok = tokio::task::spawn_blocking(move || {
            let mut ctx = match context(
                None,
                peer,
                // Borrow the inner String for the C conversation; `password`
                // (Zeroizing) is moved into the closure and wiped when it drops
                // at closure end. pam_client takes an owned copy it may not
                // scrub — residual outside our control.
                conv_mock::Conversation::with_credentials(username.clone(), &*password),
            ) {
                Ok(c) => c,
                Err(_) => return false,
            };
            // Policies often allow empty passwords for local logins (`nullok`).
            // Like OpenSSH, never accept one from the network.
            let flags = Flag::DISALLOW_NULL_AUTHTOK;
            ctx.authenticate(flags).is_ok() && ctx.acct_mgmt(flags).is_ok()
        })
        .await
        .unwrap_or(false);

        if ok {
            // PAM authenticated the name we passed in.
            match creds {
                Credentials::Password { username, .. } => Verdict::Allow {
                    user: username.clone(),
                    expires_at: None,
                },
                _ => unreachable!(),
            }
        } else {
            Verdict::Deny
        }
    }
}

/// Account stage only: expiry, `pam_access`, `pam_nologin` and similar. Logins
/// without a password never pass through [`PamBackend`], so they need this.
/// Blocking PAM C calls.
pub fn check_account(username: &str, peer: IpAddr) -> anyhow::Result<()> {
    let mut ctx = context(Some(username), peer, conv_null::Conversation::new())?;
    Ok(ctx.acct_mgmt(Flag::NONE)?)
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
