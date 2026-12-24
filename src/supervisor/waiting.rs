//! Keep a sandbox's gateway sign-in valid while its machine is still being prepared.
//!
//! The sign-in the gateway sends with a create or start lasts minutes. A guest that
//! first needs a new node can take longer, and its supervisor would then connect with
//! an expired sign-in. This uses the renewal every running supervisor already makes:
//! same call, same sandbox, same lifetime.
use super::{Authentication, GatewayCredential, authorized, connect, refreshed_token};
use crate::{
    config::{Config, SandboxId},
    proto::openshell::v1 as o,
};
use anyhow::{Context, Result};
use std::time::Duration;
use tokio::time::{Instant, sleep_until, timeout};

/// Hosted sign-ins last 300 seconds, so a gateway that is away for up to three
/// minutes when a renewal is due still finds a valid one.
pub const LAUNCH_RENEWAL_INTERVAL: Duration = Duration::from_secs(120);
/// The gateway repeats its answer to the same sign-in for 30 seconds, so a renewal
/// whose answer was lost must be tried again well before that.
const RETRY_DELAY: Duration = Duration::from_secs(5);
const RENEWAL_DEADLINE: Duration = Duration::from_secs(10);

/// What one renewal attempt left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Renewal {
    Renewed,
    /// No answer; the gateway may or may not have replaced the sign-in.
    Unanswered,
    /// The gateway decided against it; asking again cannot help.
    Refused,
}

/// Something that can be renewed while a launch runs.
trait Renew: Send {
    fn renew(&mut self) -> impl Future<Output = Renewal> + Send;
}

/// The sign-in of one sandbox whose guest is still being launched.
struct LaunchSignIn<'a> {
    config: &'a Config,
    id: &'a SandboxId,
    credential: GatewayCredential,
}

impl LaunchSignIn<'_> {
    async fn ask(&self) -> Result<GatewayCredential> {
        let mut client = connect(self.config).await?;
        let request = authorized(
            o::RefreshSandboxTokenRequest::default(),
            &self.credential.token,
        )?;
        let response = client.refresh_sandbox_token(request).await?.into_inner();
        refreshed_token(response, self.credential.session_id.as_deref())
    }
}

impl Renew for LaunchSignIn<'_> {
    async fn renew(&mut self) -> Renewal {
        let id = self.id;
        let answer = timeout(RENEWAL_DEADLINE, self.ask())
            .await
            .context("gateway did not answer in time")
            .flatten();
        match answer {
            Ok(renewed) => {
                self.credential = renewed;
                tracing::info!(sandbox=%id, "renewed the sign-in of a sandbox that waits for its guest");
                Renewal::Renewed
            }
            Err(error) if is_refusal(&error) => {
                tracing::warn!(sandbox=%id, %error, "gateway refused to renew a waiting sandbox's sign-in");
                Renewal::Refused
            }
            Err(error) => {
                tracing::warn!(sandbox=%id, %error, "could not renew a waiting sandbox's sign-in; trying again");
                Renewal::Unanswered
            }
        }
    }
}

/// Run `launch` and renew the sandbox's sign-in for as long as it takes. `launch`
/// holds every step that can take time since the gateway sent the sign-in.
/// Returns the launch result and the sign-in the supervisor must continue with.
pub(crate) async fn renew_while<T>(
    config: &Config,
    id: &SandboxId,
    authentication: &[u8],
    every: Duration,
    launch: impl Future<Output = T>,
) -> Result<(T, GatewayCredential)> {
    let authentication: Authentication =
        serde_json::from_slice(authentication).context("invalid gateway launch authentication")?;
    let mut sign_in = LaunchSignIn {
        config,
        id,
        credential: GatewayCredential {
            token: authentication.supervisor.gateway_token,
            session_id: None,
        },
    };
    let result = repeat_while(every, launch, &mut sign_in).await;
    Ok((result, sign_in.credential))
}

/// Whether the gateway answered with a decision, not with a passing failure.
fn is_refusal(error: &anyhow::Error) -> bool {
    error.downcast_ref::<tonic::Status>().is_some_and(|status| {
        matches!(
            status.code(),
            tonic::Code::Unauthenticated
                | tonic::Code::PermissionDenied
                | tonic::Code::FailedPrecondition
                | tonic::Code::InvalidArgument
                | tonic::Code::NotFound
                | tonic::Code::Unimplemented
        )
    })
}

/// Drive `launch` and renew `sign_in` every `every` until it ends. `launch` is polled
/// throughout. A renewal under way is always finished, and an unanswered one asked
/// again, because the gateway may already have replaced the sign-in.
async fn repeat_while<T>(
    every: Duration,
    launch: impl Future<Output = T>,
    sign_in: &mut impl Renew,
) -> T {
    tokio::pin!(launch);
    let mut next = Instant::now() + every;
    let mut last = Renewal::Renewed;
    let result = loop {
        tokio::select! {
            biased;
            result = &mut launch => break result,
            () = sleep_until(next), if last != Renewal::Refused => {}
        }
        let ended = {
            let renewal = sign_in.renew();
            tokio::pin!(renewal);
            tokio::select! {
                biased;
                outcome = &mut renewal => { last = outcome; None }
                result = &mut launch => { last = renewal.await; Some(result) }
            }
        };
        if let Some(result) = ended {
            break result;
        }
        next = Instant::now()
            + match last {
                Renewal::Unanswered => RETRY_DELAY.min(every),
                Renewal::Renewed | Renewal::Refused => every,
            };
    };
    if last == Renewal::Unanswered {
        sign_in.renew().await;
    }
    result
}

#[cfg(test)]
#[path = "waiting_tests.rs"]
mod tests;
