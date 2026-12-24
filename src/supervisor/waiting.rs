//! Keep a sandbox's gateway sign-in valid while its machine is still being prepared.
//!
//! The sign-in the gateway sends with a create or start lasts minutes. A guest that
//! first needs a new node can take longer, and its supervisor would then connect with
//! an expired sign-in. This uses the renewal every running supervisor already makes:
//! same call, same sandbox, same lifetime.
//!
//! A gateway that restarts during a start repeats it with the time of the last
//! renewal, so that sign-in can be nearly or fully used up. It is renewed before
//! anything of the sandbox is touched, or the start is refused.
use super::{Authentication, GatewayCredential, authorized, connect, refreshed_token};
use crate::{
    config::{Config, SandboxId},
    proto::openshell::v1 as o,
};
use anyhow::{Context, Result};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tonic::Status;

/// Hosted sign-ins last 300 seconds, so a renewal is due while `RESERVE` is left.
pub const LAUNCH_RENEWAL_INTERVAL: Duration = Duration::from_secs(120);
/// A gateway that is away for up to this long when a renewal is due still finds a
/// valid sign-in.
const RESERVE: Duration = Duration::from_secs(180);
/// The gateway repeats its answer to the same sign-in for 30 seconds, so a renewal
/// whose answer was lost must be tried again well before that.
const RETRY_DELAY: Duration = Duration::from_secs(5);
const RENEWAL_DEADLINE: Duration = Duration::from_secs(10);
/// How often a sign-in that must be renewed before the launch is asked for.
const FIRST_ATTEMPTS: usize = 3;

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

/// The gateway answered, but not for this launch.
#[derive(Debug)]
struct WrongAnswer;

impl std::fmt::Display for WrongAnswer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("gateway answered with a sign-in this launch cannot use")
    }
}

/// The sign-in of one sandbox whose guest is still being launched.
pub(crate) struct LaunchSignIn<'a> {
    config: &'a Config,
    id: &'a SandboxId,
    credential: GatewayCredential,
    every: Duration,
    /// How long after the launch begins it is first renewed; `None` for a sandbox
    /// whose supervisor does not renew either.
    first: Option<Duration>,
}

impl LaunchSignIn<'_> {
    async fn ask(&self) -> Result<GatewayCredential> {
        let mut client = connect(self.config).await?;
        let request = authorized(
            o::RefreshSandboxTokenRequest::default(),
            &self.credential.token,
        )?;
        let response = client.refresh_sandbox_token(request).await?.into_inner();
        refreshed_token(response, self.credential.session_id.as_deref()).context(WrongAnswer)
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

impl<'a> LaunchSignIn<'a> {
    /// Take the sign-in the gateway sent with a create or start. One that is partly
    /// used up is renewed here, before the caller changes anything of the sandbox.
    ///
    /// # Errors
    /// `FailedPrecondition` when the gateway refuses to renew it: this launch could
    /// never sign in. `Unavailable` when the gateway does not answer.
    pub(crate) async fn take(
        config: &'a Config,
        id: &'a SandboxId,
        authentication: &[u8],
        every: Duration,
        renews: bool,
    ) -> Result<Self, Status> {
        let supervisor = serde_json::from_slice::<Authentication>(authentication)
            .map_err(|_| Status::invalid_argument("invalid gateway launch authentication"))?
            .supervisor;
        let left = left(supervisor.gateway_expires_at, SystemTime::now());
        let mut sign_in = Self {
            config,
            id,
            credential: GatewayCredential {
                token: supervisor.gateway_token,
                session_id: supervisor.runtime_generation,
            },
            every,
            first: renews.then(|| first_renewal(left, every)),
        };
        if sign_in.first == Some(Duration::ZERO) {
            renew_before_launch(&mut sign_in).await?;
            sign_in.first = Some(every);
        }
        Ok(sign_in)
    }

    /// Run `launch` and renew the sign-in for as long as it takes. `launch` holds
    /// every step that can take time since the sign-in was taken. Returns the launch
    /// result and the sign-in the supervisor must continue with.
    pub(crate) async fn renew_while<T>(
        mut self,
        launch: impl Future<Output = T>,
    ) -> (T, GatewayCredential) {
        let result = match self.first {
            Some(first) => repeat_while(first, self.every, launch, &mut self).await,
            None => launch.await,
        };
        (result, self.credential)
    }
}

/// How long a sign-in that ends at `expires_at` is still valid; `None` when it has
/// no end.
fn left(expires_at: i64, now: SystemTime) -> Option<Duration> {
    let end = u64::try_from(expires_at).ok().filter(|end| *end > 0)?;
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    Some(Duration::from_secs(end).saturating_sub(now))
}

fn first_renewal(left: Option<Duration>, every: Duration) -> Duration {
    left.map_or(every, |left| every.min(left.saturating_sub(RESERVE)))
}

async fn renew_before_launch(sign_in: &mut impl Renew) -> Result<(), Status> {
    for attempt in 1..=FIRST_ATTEMPTS {
        match sign_in.renew().await {
            Renewal::Renewed => return Ok(()),
            Renewal::Refused => {
                return Err(Status::failed_precondition(crate::recovery::START_REFUSED));
            }
            Renewal::Unanswered if attempt < FIRST_ATTEMPTS => sleep(RETRY_DELAY).await,
            Renewal::Unanswered => {}
        }
    }
    Err(Status::unavailable(
        "the gateway did not renew the launch sign-in; start the sandbox again",
    ))
}

/// Whether the gateway answered with a decision, not with a passing failure.
fn is_refusal(error: &anyhow::Error) -> bool {
    if error.is::<WrongAnswer>() {
        return true;
    }
    error.downcast_ref::<Status>().is_some_and(|status| {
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

/// Drive `launch` and renew `sign_in` after `first` and then every `every` until it
/// ends. `launch` is polled throughout. A renewal under way is always finished, and an
/// unanswered one asked again, because the gateway may already have replaced the
/// sign-in. A refusal ends only the renewals: the sign-in in hand can still be valid
/// for minutes, and if the sandbox is gone its supervisor stops the guest.
async fn repeat_while<T>(
    first: Duration,
    every: Duration,
    launch: impl Future<Output = T>,
    sign_in: &mut impl Renew,
) -> T {
    tokio::pin!(launch);
    let mut next = Instant::now() + first;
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
