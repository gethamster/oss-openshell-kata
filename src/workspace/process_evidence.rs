//! Cancellation evidence left behind by a controller that is gone.
//!
//! A cancel request and its acknowledgement are consumed protocol state, not a
//! lasting verdict. When the controller and whoever waited on it are both gone
//! (a stopped sandbox, a torn-down copy), the files stay. A command restarted
//! under the same canonical ID, such as an owner workload, must not be refused
//! by them forever. Hosted, 27 November 2026: one cancelled copy left them, and
//! every later restart of that workspace failed until its owner replaced it.
use super::{Record, Workspace, cancelled, is_missing, process_directory, read_record};
use anyhow::{Context, Result, ensure};
use uuid::Uuid;

/// Retire leftover cancellation evidence before a new controller publishes
/// `id`. Runs under the records lock. `stale` is the previous record, already
/// proven to name a controller that is gone.
///
/// Retired: a cancel request or acknowledgement naming a controller that is
/// gone, and the pre-launch cancellation marker once a controller has published
/// after it. Refused, as before: a pending capability request, unreadable
/// evidence, and a drain failure of the previous controller's own descendants.
pub(super) fn retire(workspace: &Workspace, id: &str, stale: Option<&Record>) -> Result<()> {
    let directory = process_directory(workspace)?;
    if super::super::capability::read(workspace, id)?.is_some() {
        anyhow::bail!("workspace process has retained capability.json evidence");
    }
    let request = gone(
        read_record(workspace, &format!("{id}.cancel")),
        "cancel.json",
    )?;
    let acknowledged = gone(
        read_record(workspace, &format!("{id}.cancel-ack")),
        "cancel-ack.json",
    )?;
    let failed = super::drain_failed(workspace, id)?;
    if failed {
        // The only drain failure that says nothing about the previous run's
        // own descendants: its controller refused a leftover request naming an
        // earlier controller, which releases before this change made. A request
        // for the previous controller itself keeps refusing.
        ensure!(
            stale.is_some()
                && request
                    .as_ref()
                    .is_some_and(|request| Some(request) != stale)
                && !run_has_live_process(id)?,
            "workspace process has retained drain-failed evidence"
        );
    }
    // The marker cancels the launch that follows it. A published record proves
    // a controller checked it after publishing, so it has taken effect.
    let marker = stale.is_some() && cancelled(workspace, id)?;
    if request.is_none() && acknowledged.is_none() && !marker && !failed {
        return Ok(());
    }
    for suffix in ["cancel.json", "cancel-ack.json"] {
        remove(&directory, &format!("{id}.{suffix}"))?;
    }
    if marker {
        remove(&directory, &format!("{id}.cancelled"))?;
    }
    if failed {
        directory.rename(
            format!("{id}.drain-failed"),
            &directory,
            format!("{id}.drain-failed.retired-{}", Uuid::new_v4()),
        )?;
    }
    super::super::files::sync_directory(&directory)?;
    eprintln!(
        "kata-workspace: retired cancellation evidence of workspace process {id} left by a controller that is gone"
    );
    Ok(())
}

/// Remove a consumed request and acknowledgement once the caller has read the
/// acknowledgement of exactly `record`. Runs under the records lock.
pub(super) fn consume_acknowledged(workspace: &Workspace, id: &str, record: &Record) -> Result<()> {
    let directory = process_directory(workspace)?;
    if read_record(workspace, &format!("{id}.cancel-ack"))?.as_ref() != Some(record) {
        return Ok(());
    }
    if read_record(workspace, &format!("{id}.cancel"))?.is_some_and(|request| &request != record) {
        return Ok(());
    }
    remove(&directory, &format!("{id}.cancel.json"))?;
    remove(&directory, &format!("{id}.cancel-ack.json"))?;
    super::super::files::sync_directory(&directory)
}

/// Remove a request that its controller exited without answering, once no
/// process of the command remains, with any acknowledgement it left for
/// exactly `record`. Evidence naming another controller stays. Runs under the
/// records lock.
pub(super) fn consume_unanswered(workspace: &Workspace, id: &str, record: &Record) -> Result<()> {
    let directory = process_directory(workspace)?;
    for suffix in ["cancel", "cancel-ack"] {
        if read_record(workspace, &format!("{id}.{suffix}"))?.as_ref() == Some(record) {
            remove(&directory, &format!("{id}.{suffix}.json"))?;
        }
    }
    super::super::files::sync_directory(&directory)
}

/// Remove the pre-launch cancellation marker once a launch has honored it.
pub(super) fn consume_marker(workspace: &Workspace, id: &str) -> Result<()> {
    let directory = process_directory(workspace)?;
    if cancelled(workspace, id)? {
        remove(&directory, &format!("{id}.cancelled"))?;
        super::super::files::sync_directory(&directory)?;
    }
    Ok(())
}

/// Read evidence that must name a controller that is gone.
fn gone(record: Result<Option<Record>>, name: &str) -> Result<Option<Record>> {
    let context = || format!("workspace process has retained {name} evidence");
    let record = record.with_context(context)?;
    if let Some(record) = &record {
        super::require_stale(record).with_context(context)?;
    }
    Ok(record)
}

fn remove(directory: &cap_std::fs::Dir, name: &str) -> Result<()> {
    match directory.remove_file(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Whether any live process still carries this run's command identity, which
/// every command and descendant inherits unless it rewrites its environment.
pub(super) fn run_has_live_process(id: &str) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let needle = format!("OPENSHELL_WORKSPACE_COMMAND_ID={id}");
    let own = rustix::process::getpid().as_raw_nonzero().get();
    let uid = rustix::process::geteuid().as_raw();
    for (index, entry) in std::fs::read_dir("/proc")?.enumerate() {
        ensure!(index < 65_536, "workspace process listing limit exceeded");
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if pid == own {
            continue;
        }
        let error = match std::fs::read(format!("/proc/{pid}/environ")) {
            Ok(environment) => {
                if environment
                    .split(|byte| *byte == 0)
                    .any(|variable| variable == needle.as_bytes())
                {
                    return Ok(true);
                }
                continue;
            }
            Err(error) => anyhow::Error::from(error),
        };
        // A process that exits between the listing and the read is gone.
        let exited = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
            == Some(rustix::io::Errno::SRCH.raw_os_error());
        if exited || is_missing(&error) {
            continue;
        }
        // Another user's process cannot descend from this run without a
        // privilege change; one of ours that cannot be read is not proven gone.
        let denied = error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
        let other_user = denied
            && match std::fs::metadata(format!("/proc/{pid}")) {
                Ok(metadata) => metadata.uid() != uid,
                Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            };
        if !other_user {
            return Err(error.context("read workspace process environment"));
        }
    }
    Ok(false)
}
