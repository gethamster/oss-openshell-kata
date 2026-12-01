use crate::config::{Config, RuntimeProfile, SandboxId};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{net::IpAddr, path::PathBuf, process::Stdio, time::Duration};
use tokio::process::{Child, Command};

/// Startup behavior for a user command carried over the private SSH relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShellMode {
    #[default]
    Login,
    NonLogin,
}

/// Trusted lifecycle output describing a pinned SSH route to one guest.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guest {
    pub sandbox_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub private_key_path: PathBuf,
    pub known_hosts_path: PathBuf,
    #[serde(default)]
    pub enforcement: Option<crate::profile::EnforcementEvidence>,
    #[serde(default)]
    pub runtime_identity: Option<String>,
}
impl Guest {
    pub fn validate(&self, id: &SandboxId) -> Result<()> {
        if self.sandbox_id != id.as_str()
            || !self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            || self.port == 0
        {
            bail!("lifecycle returned an invalid guest route");
        }
        if self.username.is_empty()
            || !self
                .username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            bail!("invalid guest user");
        }
        if !self.private_key_path.is_absolute() || !self.known_hosts_path.is_absolute() {
            bail!("guest authentication paths must be absolute");
        }
        Ok(())
    }

    fn validate_for(&self, config: &Config, id: &SandboxId) -> Result<()> {
        if config.runtime_profile == RuntimeProfile::Local {
            return self.validate(id);
        }
        let network = crate::hosted::validate_network(
            config
                .guest_network_cidr
                .as_deref()
                .context("hosted guest network required")?,
        )?;
        let valid_ip = self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| network.contains(&ip));
        if self.sandbox_id != id.as_str()
            || !valid_ip
            || self.port != 22
            || self.username != "sandbox"
            || !self.private_key_path.is_absolute()
            || !self.known_hosts_path.is_absolute()
            || self
                .runtime_identity
                .as_deref()
                .is_none_or(|value| uuid::Uuid::parse_str(value).is_err())
        {
            bail!("invalid hosted guest endpoint or generation");
        }
        Ok(())
    }

    fn command(&self, config: &Config) -> Command {
        let mut command = Command::new(&config.ssh);
        command
            .args([
                "-F",
                "/dev/null",
                "-T",
                "-oBatchMode=yes",
                "-oIdentitiesOnly=yes",
                "-oStrictHostKeyChecking=yes",
                "-oGlobalKnownHostsFile=/dev/null",
                "-oUpdateHostKeys=no",
                "-oForwardAgent=no",
                "-oControlMaster=no",
                "-oServerAliveInterval=30",
                "-oServerAliveCountMax=3",
                "-oLogLevel=ERROR",
            ])
            .arg(format!(
                "-oUserKnownHostsFile={}",
                self.known_hosts_path.display()
            ))
            .arg("-i")
            .arg(&self.private_key_path)
            .arg("-p")
            .arg(self.port.to_string())
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_ASKPASS")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    pub fn exec(&self, config: &Config, command: &str) -> Result<Child> {
        self.command(config)
            .arg("--")
            .arg(format!("{}@{}", self.username, self.host))
            .arg(command)
            .spawn()
            .context("starting isolated guest SSH execution")
    }
    /// Execute the gateway's command as one literal Bash command argument.
    /// Non-login execution also clears shell startup-file environment hooks.
    /// `environment` carries provider placeholders and trust settings only.
    pub fn exec_shell(
        &self,
        config: &Config,
        command: Option<&str>,
        mode: ShellMode,
        environment: &[(String, String)],
    ) -> Result<Child> {
        let assignments = environment_assignments(environment)?;
        let mut invocation = match (mode, assignments.is_empty()) {
            (ShellMode::Login, true) => "exec /bin/bash -l".to_owned(),
            (ShellMode::Login, false) => format!("exec /usr/bin/env{assignments} /bin/bash -l"),
            (ShellMode::NonLogin, _) => format!(
                "exec /usr/bin/env -u BASH_ENV -u ENV{assignments} /bin/bash --noprofile --norc"
            ),
        };
        if let Some(command) = command {
            invocation.push_str(" -c ");
            invocation.push_str(&crate::config::shell_quote(command));
        }
        self.exec(config, &invocation)
    }
    pub fn sftp(&self, config: &Config) -> Result<Child> {
        self.command(config)
            .arg("-s")
            .arg("--")
            .arg(format!("{}@{}", self.username, self.host))
            .arg("sftp")
            .spawn()
            .context("starting isolated guest SFTP")
    }
    pub fn tcp(&self, config: &Config, host: &str, port: u32) -> Result<Child> {
        if !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) && host != "localhost" {
            bail!("preview target must be loopback");
        }
        if port == 0 || port > u16::MAX.into() {
            bail!("invalid preview port");
        }
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        self.command(config)
            .arg("-W")
            .arg(target)
            .arg("--")
            .arg(format!("{}@{}", self.username, self.host))
            .spawn()
            .context("starting guest TCP relay")
    }
}

/// Render validated `NAME=value` arguments for `/usr/bin/env`, each quoted.
pub fn environment_assignments(environment: &[(String, String)]) -> Result<String> {
    let mut rendered = String::new();
    for (name, value) in environment {
        let mut bytes = name.bytes();
        if !bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
            || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            bail!("invalid guest environment name");
        }
        rendered.push(' ');
        rendered.push_str(&crate::config::shell_quote(&format!("{name}={value}")));
    }
    Ok(rendered)
}

/// Install one provider snapshot in the sandbox's host broker.
///
/// The protobuf snapshot carries credentials, so it travels only over the
/// lifecycle helper's stdin; the result holds placeholders and the public CA.
pub async fn install_provider_credentials(
    config: &Config,
    id: &SandboxId,
    snapshot: &[u8],
) -> Result<crate::network::mediation::GuestMaterial> {
    use tokio::io::AsyncWriteExt;
    let mut command = Command::new(&config.lifecycle);
    command
        .args(&config.lifecycle_arg)
        .arg("credentials")
        .arg(id.as_str());
    hosted_environment(&mut command, config);
    command
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let _slot = lifecycle_slots("verify")
        .acquire()
        .await
        .context("lifecycle slots closed")?;
    let output = tokio::time::timeout(Duration::from_secs(30), async {
        let mut child = command.spawn().context("running provider installation")?;
        let mut stdin = child.stdin.take().context("lifecycle stdin unavailable")?;
        let feed = async move {
            stdin.write_all(snapshot).await?;
            stdin.shutdown().await
        };
        let (fed, output) = tokio::join!(feed, child.wait_with_output());
        let output = output.context("running provider installation")?;
        if output.status.success() {
            fed.context("sending provider snapshot")?;
        }
        Ok::<_, anyhow::Error>(output)
    })
    .await
    .context("provider installation timed out")??;
    if !output.status.success() {
        let diagnostic: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(4096)
            .collect();
        tracing::error!(sandbox=%id, stderr=%diagnostic, "provider installation failed");
        bail!("provider installation failed with status {}", output.status);
    }
    let material: crate::network::mediation::GuestMaterial =
        serde_json::from_slice(&output.stdout).context("decoding provider material")?;
    if material.sandbox_id != id.as_str() {
        bail!("provider material names another sandbox");
    }
    Ok(material)
}

/// Concurrent lifecycle processes that provision or tear down guests.
pub const PROVISIONING_SLOTS: usize = 16;
/// Concurrent lifecycle processes that revalidate running guests, budgeted apart
/// from provisioning so neither starves the other.
pub const OBSERVATION_SLOTS: usize = 16;

fn lifecycle_slots(action: &str) -> &'static tokio::sync::Semaphore {
    static PROVISIONING: tokio::sync::Semaphore =
        tokio::sync::Semaphore::const_new(PROVISIONING_SLOTS);
    static OBSERVATION: tokio::sync::Semaphore =
        tokio::sync::Semaphore::const_new(OBSERVATION_SLOTS);
    if matches!(action, "verify" | "update") {
        &OBSERVATION
    } else {
        &PROVISIONING
    }
}

/// Whether an error is a missed deadline (host or gateway contention) rather
/// than a verified result. Callers may retry these; verified failures stand.
pub fn is_deadline(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<tokio::time::error::Elapsed>()
            || cause
                .downcast_ref::<tonic::Status>()
                .is_some_and(|status| status.code() == tonic::Code::DeadlineExceeded)
    })
}

pub async fn lifecycle(config: &Config, action: &str, id: &SandboxId) -> Result<Option<Guest>> {
    lifecycle_with_policy(config, action, id, None, None).await
}

pub async fn lifecycle_with_policy(
    config: &Config,
    action: &str,
    id: &SandboxId,
    policy: Option<&crate::profile::VmPolicy>,
    nonce: Option<&str>,
) -> Result<Option<Guest>> {
    lifecycle_for_policy(config, action, id, None, policy, nonce).await
}

pub async fn lifecycle_for(
    config: &Config,
    action: &str,
    id: &SandboxId,
    workspace: Option<&str>,
) -> Result<Option<Guest>> {
    lifecycle_for_policy(config, action, id, workspace, None, None).await
}

pub async fn lifecycle_for_policy(
    config: &Config,
    action: &str,
    id: &SandboxId,
    workspace: Option<&str>,
    policy: Option<&crate::profile::VmPolicy>,
    nonce: Option<&str>,
) -> Result<Option<Guest>> {
    lifecycle_for_network(config, action, id, workspace, policy, nonce, None).await
}

/// Launch with a separate hosted capability, without local VM resource assumptions.
pub async fn lifecycle_for_network(
    config: &Config,
    action: &str,
    id: &SandboxId,
    workspace: Option<&str>,
    policy: Option<&crate::profile::VmPolicy>,
    nonce: Option<&str>,
    initial_network: Option<&crate::network::NetworkPolicy>,
) -> Result<Option<Guest>> {
    if policy.is_some() && nonce.is_none() {
        bail!("runtime enforcement requires a proof challenge");
    }
    if let Some(nonce) = nonce {
        crate::runtime::model::validate_nonce(nonce)?;
    }
    let policy_file = policy
        .map(|policy| -> Result<_> {
            let mut file = tempfile::NamedTempFile::new()?;
            serde_json::to_writer(&mut file, policy)?;
            file.as_file().sync_all()?;
            Ok(file)
        })
        .transpose()?;
    let network_file = initial_network.map(private_json).transpose()?;
    let mut command = Command::new(&config.lifecycle);
    command
        .args(&config.lifecycle_arg)
        .arg(action)
        .arg(id.as_str());
    hosted_environment(&mut command, config);
    if let Some(file) = &network_file {
        command.env("OPENSHELL_KATA_INITIAL_NETWORK_POLICY_FILE", file.path());
    } else {
        command.env_remove("OPENSHELL_KATA_INITIAL_NETWORK_POLICY_FILE");
    }
    for (name, value) in [
        ("OPENSHELL_KATA_GUEST_IMAGE", &config.guest_image),
        (
            "OPENSHELL_KATA_GUEST_NETWORK_CIDR",
            &config.guest_network_cidr,
        ),
    ] {
        if let Some(value) = value {
            command.env(name, value);
        } else {
            command.env_remove(name);
        }
    }
    if let Some(workspace) = workspace {
        command.env("OPENSHELL_KATA_WORKSPACE", workspace);
    }
    if config.resource_shape.is_default() {
        command.env_remove("OPENSHELL_KATA_RESOURCE_SHAPE");
    } else {
        command.env(
            "OPENSHELL_KATA_RESOURCE_SHAPE",
            config.resource_shape.declaration(),
        );
    }
    if let Some(file) = &policy_file {
        command.arg("--policy-file").arg(file.path());
    }
    if let Some(nonce) = nonce {
        command.arg("--proof-nonce").arg(nonce);
    }
    let timeout = Duration::from_secs(match (config.runtime_profile, action) {
        (RuntimeProfile::Kubernetes, "create" | "start" | "stop" | "delete" | "abort") => 660,
        (_, "create" | "start") => 600,
        // Ending the previous generation's processes, a network update and a
        // full observation, each bounded on its own.
        (_, "adopt") => 90,
        _ => 30,
    });
    // The deadline bounds execution only; waiting for a slot is not charged to it.
    let _slot = lifecycle_slots(action)
        .acquire()
        .await
        .context("lifecycle slots closed")?;
    let output = tokio::time::timeout(
        timeout,
        command
            .env_remove("SSH_AUTH_SOCK")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("guest lifecycle timed out")?
    .context("running guest lifecycle")?;
    if !output.status.success() {
        let diagnostic: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(4096)
            .collect();
        tracing::error!(action, sandbox=%id, stderr=%diagnostic, "guest lifecycle failed");
        bail!(
            "guest lifecycle {action} failed with status {}",
            output.status
        );
    }
    if matches!(action, "create" | "start")
        || (config.runtime_profile == RuntimeProfile::Local
            && matches!(action, "verify" | "update" | "adopt"))
    {
        let guest: Guest =
            serde_json::from_slice(&output.stdout).context("decoding guest lifecycle metadata")?;
        guest.validate_for(config, id)?;
        if let Some(policy) = policy {
            guest
                .enforcement
                .as_ref()
                .context("runtime enforcement evidence missing")?
                .validate(
                    id.as_str(),
                    nonce.context("runtime enforcement requires a proof challenge")?,
                    policy,
                )?;
        }
        Ok(Some(guest))
    } else {
        Ok(None)
    }
}

pub async fn verify_runtime(
    config: &Config,
    sandbox: &crate::proto::openshell::compute::v1::DriverSandbox,
    identity: &str,
) -> Result<()> {
    if config.runtime_profile == RuntimeProfile::Local {
        return Ok(());
    }
    let mut command = Command::new(&config.lifecycle);
    let nonce = uuid::Uuid::new_v4().to_string();
    command
        .args(&config.lifecycle_arg)
        .arg("verify")
        .arg(&sandbox.id)
        .env(
            "OPENSHELL_KATA_GUEST_NETWORK_CIDR",
            config.guest_network_cidr.as_deref().unwrap_or(""),
        )
        .stdin(Stdio::null())
        .kill_on_drop(true);
    hosted_environment(&mut command, config);
    if config.hosted_network_config.is_some() {
        command.arg("--proof-nonce").arg(&nonce);
    }
    let output = bounded_output(command, Duration::from_secs(15)).await?;
    if !output.status.success() {
        bail!("live Kubernetes runtime verification failed");
    }
    let proof: crate::hosted::RuntimeProof = serde_json::from_slice(&output.stdout)?;
    let origin = workspace_origin(config, &sandbox.workspace).await?;
    proof.validate_for_profile(
        sandbox,
        config.guest_image.as_deref().unwrap_or(""),
        &config.resource_shape,
        identity,
        config.hosted_network_config.as_deref(),
        &nonce,
        None,
        origin.as_ref(),
    )
}

/// The launcher's answer to a workspace grant lookup. A `refusal` is a
/// completed lookup that found a grant it cannot honor, such as a malformed
/// annotation; it is never confused with a lookup that did not complete.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceOrigin {
    origin: Option<crate::network::Endpoint>,
    #[serde(default)]
    refusal: Option<String>,
}

fn origin_command(config: &Config, workspace: &str) -> std::process::Command {
    let mut command = std::process::Command::new(&config.lifecycle);
    command
        .args(&config.lifecycle_arg)
        .arg("workspace-origin")
        .arg(workspace)
        .env_remove("OPENSHELL_KATA_NETWORK_POLICY_FILE")
        .env_remove("OPENSHELL_KATA_RUNTIME_IDENTITY")
        .stdin(Stdio::null());
    command
}

/// Read a lookup's answer. A failed or unreadable answer is unavailable, not a
/// refusal; a launcher refusal or an invalid grant is a completed refusal.
fn decode_origin(output: &std::process::Output) -> Result<Option<crate::network::Endpoint>> {
    use crate::config::AdmissionUnavailable;
    if !output.status.success() {
        return Err(
            anyhow::anyhow!("workspace origin lookup failed ({})", output.status)
                .context(AdmissionUnavailable),
        );
    }
    let decoded: WorkspaceOrigin = serde_json::from_slice(&output.stdout)
        .context("workspace origin lookup answer unreadable")
        .context(AdmissionUnavailable)?;
    if let Some(refusal) = decoded.refusal {
        bail!("workspace origin refused: {refusal}");
    }
    if let Some(origin) = &decoded.origin {
        crate::network::validate_workspace_origin(origin)?;
    }
    Ok(decoded.origin)
}

/// The operator's grant on a hosted workspace's namespace (its tenant's own
/// host), read through the trusted launcher. None without brokered networking.
pub fn workspace_origin_blocking(
    config: &Config,
    workspace: &str,
) -> Result<Option<crate::network::Endpoint>> {
    if config.hosted_network_config.is_none() {
        return Ok(None);
    }
    let output = bounded_blocking_output(origin_command(config, workspace), ORIGIN_LOOKUP_DEADLINE)
        .context("workspace origin lookup failed")
        .context(crate::config::AdmissionUnavailable)?;
    decode_origin(&output)
}

/// How long a workspace grant lookup may take before admission fails closed.
const ORIGIN_LOOKUP_DEADLINE: Duration = Duration::from_secs(15);

/// Run a short operator command to completion within `deadline`; a command
/// still running at the deadline is killed and refused.
fn bounded_blocking_output(
    mut command: std::process::Command,
    deadline: Duration,
) -> Result<std::process::Output> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running guest lifecycle")?;
    let started = std::time::Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output().context("running guest lifecycle");
        }
        if started.elapsed() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("runtime command deadline exceeded");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// [`workspace_origin_blocking`] for asynchronous callers.
pub async fn workspace_origin(
    config: &Config,
    workspace: &str,
) -> Result<Option<crate::network::Endpoint>> {
    if config.hosted_network_config.is_none() {
        return Ok(None);
    }
    let output = bounded_output(
        Command::from(origin_command(config, workspace)),
        ORIGIN_LOOKUP_DEADLINE,
    )
    .await
    .context("workspace origin lookup failed")
    .context(crate::config::AdmissionUnavailable)?;
    decode_origin(&output)
}

fn private_json(value: &impl serde::Serialize) -> Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(&mut file, value)?;
    file.as_file().sync_all()?;
    Ok(file)
}

fn hosted_environment(command: &mut Command, config: &Config) {
    for name in [
        "OPENSHELL_KATA_NETWORK_POLICY_FILE",
        "OPENSHELL_KATA_RUNTIME_IDENTITY",
    ] {
        command.env_remove(name);
    }
    if let Some(path) = &config.hosted_network_config {
        command.env("OPENSHELL_KATA_HOSTED_NETWORK_CONFIG", path);
    } else {
        command.env_remove("OPENSHELL_KATA_HOSTED_NETWORK_CONFIG");
    }
}

/// Renew authority only with a newly compiled fresh gateway snapshot.
pub async fn enforce_hosted_network(
    config: &Config,
    sandbox: &crate::proto::openshell::compute::v1::DriverSandbox,
    identity: &str,
    policy: &crate::network::NetworkPolicy,
) -> Result<()> {
    let nonce = uuid::Uuid::new_v4().to_string();
    let file = private_json(policy)?;
    let mut command = Command::new(&config.lifecycle);
    hosted_environment(&mut command, config);
    command
        .args(&config.lifecycle_arg)
        .arg("apply-network")
        .arg(&sandbox.id)
        .arg("--proof-nonce")
        .arg(&nonce)
        .env("OPENSHELL_KATA_NETWORK_POLICY_FILE", file.path())
        .env("OPENSHELL_KATA_RUNTIME_IDENTITY", identity)
        .env(
            "OPENSHELL_KATA_GUEST_NETWORK_CIDR",
            config.guest_network_cidr.as_deref().unwrap_or(""),
        )
        .stdin(Stdio::null());
    let output = bounded_output(command, Duration::from_secs(15)).await?;
    if !output.status.success() {
        bail!("hosted network authorization failed");
    }
    let proof: crate::hosted::RuntimeProof = serde_json::from_slice(&output.stdout)?;
    let origin = workspace_origin(config, &sandbox.workspace).await?;
    proof.validate_for_profile(
        sandbox,
        config.guest_image.as_deref().unwrap_or(""),
        &config.resource_shape,
        identity,
        config.hosted_network_config.as_deref(),
        &nonce,
        Some(policy),
        origin.as_ref(),
    )
}

async fn bounded_output(mut command: Command, duration: Duration) -> Result<std::process::Output> {
    tokio::time::timeout(duration, command.kill_on_drop(true).output())
        .await
        .context("runtime command deadline exceeded")?
        .context("running guest lifecycle")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_environment_is_quoted_and_names_are_validated() {
        let rendered = environment_assignments(&[
            (
                "CLAUDE_CODE_OAUTH_TOKEN".into(),
                "openshell:resolve:env:CLAUDE_CODE_OAUTH_TOKEN".into(),
            ),
            ("X".into(), "a'b $c".into()),
        ])
        .expect("valid environment");
        assert_eq!(
            rendered,
            " 'CLAUDE_CODE_OAUTH_TOKEN=openshell:resolve:env:CLAUDE_CODE_OAUTH_TOKEN' 'X=a'\\''b $c'"
        );
        for name in ["", "1X", "A-B", "A B", "A=B"] {
            assert!(environment_assignments(&[(name.into(), "v".into())]).is_err());
        }
    }

    #[tokio::test]
    async fn hanging_runtime_command_has_a_deadline() {
        let mut command = Command::new("/bin/sleep");
        command.arg("10");
        let result = bounded_output(command, Duration::from_millis(20)).await;
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod origin_lookup_tests {
    use super::*;

    #[test]
    fn a_hung_lookup_is_killed_and_refused_at_its_deadline() -> Result<()> {
        let mut hung = std::process::Command::new("/bin/sh");
        hung.args(["-c", "sleep 30"]);
        let started = std::time::Instant::now();
        assert!(bounded_blocking_output(hung, Duration::from_millis(200)).is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
        let mut quick = std::process::Command::new("/bin/sh");
        quick.args(["-c", "echo '{\"origin\":null}'"]);
        let output = bounded_blocking_output(quick, Duration::from_secs(5))?;
        assert_eq!(decode_origin(&output)?, None);
        Ok(())
    }
}
