//! The first calls of a supervisor whose guest just became ready. The gateway may be
//! restarting at that moment, or still be writing the end of the start itself.
use super::{
    GATEWAY_RECONNECT_BACKOFF_MAX, GATEWAY_RECONNECT_BACKOFF_MIN, GATEWAY_RECONNECT_BUDGET, Result,
    Runtime, is_gateway_loss,
};
use crate::proto::openshell::v1 as o;
use std::time::Duration;
use tokio::time::{Instant, sleep};
use tonic::{Code, transport::Channel};

const REPORT_ATTEMPTS: usize = 5;
const REPORT_RETRY_DELAY: Duration = Duration::from_millis(200);

type Client = o::open_shell_client::OpenShellClient<Channel>;

impl Runtime {
    /// Connect to the gateway, and wait for one that is away as long as a supervisor
    /// that already runs would.
    pub(super) async fn first_client(&self) -> Result<Client> {
        let since = Instant::now();
        let mut backoff = GATEWAY_RECONNECT_BACKOFF_MIN;
        loop {
            match self.client().await {
                Err(error)
                    if is_gateway_loss(&error) && since.elapsed() < GATEWAY_RECONNECT_BUDGET =>
                {
                    tracing::warn!(sandbox=%self.id, %error, "the guest is ready; waiting for the gateway");
                }
                result => return result,
            }
            sleep(backoff).await;
            backoff = (backoff * 2).min(GATEWAY_RECONNECT_BACKOFF_MAX);
        }
    }

    /// Report this supervisor's admission. The gateway answers `Aborted`, and records
    /// nothing, when it wrote the same sandbox at that moment. It checks each repeat
    /// anew, so one for a configuration that changed meanwhile still fails.
    pub(super) async fn report_admission(
        &self,
        client: &mut Client,
        report: o::ReportSandboxConfigurationRequest,
    ) -> Result<()> {
        for _ in 1..REPORT_ATTEMPTS {
            let request = self.request(report.clone())?;
            match client.report_sandbox_configuration(request).await {
                Err(status) if status.code() == Code::Aborted => {
                    tracing::info!(sandbox=%self.id, "the gateway wrote this sandbox at the same moment; reporting again");
                    sleep(REPORT_RETRY_DELAY).await;
                }
                result => return Ok(result.map(drop)?),
            }
        }
        let request = self.request(report)?;
        Ok(client
            .report_sandbox_configuration(request)
            .await
            .map(drop)?)
    }
}
