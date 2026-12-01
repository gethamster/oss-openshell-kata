//! Re-attach to a native guest that kept running across an adapter restart.
//!
//! The host SSH tunnel to the guest lives in the adapter's cgroup and ends with
//! it, so adoption reopens it before anything else, ends the previous
//! generation's command processes through it, and proves a command still runs
//! through it. Every later verification proves a command still runs through the
//! tunnel, without reopening one that died.

use super::{Node, Record, StateDirectory, transport};
use crate::guest::Guest;
use anyhow::{Context, Result, bail};
use std::time::Duration;

/// The guest-side scan and kill, run by the sandbox user's `/bin/sh`.
const END_GENERATION: &str = include_str!("end_generation.sh");
/// One-second rounds the guest waits for its targets to exit after SIGKILL.
const END_ROUNDS: u32 = 10;
const END_TIMEOUT: Duration = Duration::from_secs(30);

/// Reopen the host tunnel when it is gone (a live one is kept) and prove a
/// command runs in the guest through it.
///
/// # Errors
/// Reports a tunnel that cannot be reopened or a guest that runs no command.
pub(super) async fn reach(
    node: &Node,
    state: &StateDirectory,
    id: &str,
    record: &Record,
) -> Result<Guest> {
    let guest = record.route.guest(None);
    transport::open_tunnel(
        node,
        state,
        id,
        &record.attachment.guest_ip.to_string(),
        &guest,
    )
    .await
    .context("reopening the host tunnel to the guest")?;
    transport::prove_exec(node, &guest, transport::ADOPTION_EXEC_PROOF).await?;
    Ok(guest)
}

/// Prove a command runs in the guest through its existing host tunnel. A tunnel
/// that died is not reopened: verification fails, so an unreachable guest is
/// never reported Ready.
///
/// # Errors
/// Reports a guest that runs no command through the tunnel.
pub(super) async fn prove_reachable(node: &Node, record: &Record) -> Result<()> {
    transport::prove_exec(
        node,
        &record.route.guest(None),
        transport::VERIFY_EXEC_PROOF,
    )
    .await
}

/// End the command processes the previous generation left in the guest: every
/// process of the sandbox user in the guest's own PID namespace, except the
/// session this runs in. Its main lost its adapter session, but commands the
/// workspace helper detached (`setsid`, subreaper) outlive it and would run
/// beside the next generation's main. Container workloads (a nested PID
/// namespace, whatever their user), root services and the guest init are never
/// touched. The guest confirms none of its targets survive.
///
/// A generation run by a guest-resident holder must keep the holder's session;
/// the guest script spares any session it is given. No adapter starts such a
/// holder yet, so none is passed: the keep-list ships with the holder client.
///
/// # Errors
/// Reports a failed SSH session, a process the guest cannot classify, or
/// targets still running after the bounded rounds. Adoption then fails.
pub(super) async fn end_previous_generation(node: &Node, guest: &Guest) -> Result<String> {
    let command = end_generation_command(&[]);
    let arguments = transport::guest_arguments(guest, &command)?;
    let output = node.raw_command("ssh", &arguments, END_TIMEOUT).await?;
    if !output.status.success() {
        bail!(
            "the previous generation's processes were not ended ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let ended = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !ended.starts_with("ended:") {
        bail!("the guest did not confirm the previous generation ended");
    }
    Ok(ended)
}

fn end_generation_command(spare_sessions: &[u32]) -> String {
    let spare: String = spare_sessions
        .iter()
        .map(|session| format!(" {session}"))
        .collect();
    format!(
        "exec /bin/sh -c '{END_GENERATION}' end-generation end /proc \"$(id -u)\" {END_ROUNDS}{spare}"
    )
}

#[cfg(test)]
#[path = "adoption_tests.rs"]
mod tests;
