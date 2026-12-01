use super::*;

#[cfg(target_os = "linux")]
#[test]
fn stale_process_record_can_be_replaced_after_controller_exit() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let pid = rustix::process::getpid();
    let current = Record {
        version: 1,
        pid: pid.as_raw_nonzero().get() as u32,
        start: identity(pid).expect("current process").start,
    };
    for id in [id.clone(), format!("{id}.hold")] {
        let stale = Record {
            start: 0,
            ..current
        };
        publish_record(&workspace, &id, &stale).expect("old process identity");
        publish_record(&workspace, &id, &current).expect("replace stale identity");
        assert_eq!(
            read_record(&workspace, &id).expect("record").as_ref(),
            Some(&current)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn live_process_record_cannot_be_replaced() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let pid = rustix::process::getpid();
    let current = Record {
        version: 1,
        pid: pid.as_raw_nonzero().get() as u32,
        start: identity(pid).expect("current process").start,
    };
    publish_record(&workspace, &id, &current).expect("live identity");
    assert!(publish_record(&workspace, &id, &current).is_err());
    assert!(cleanup_record(&workspace, &id, current.pid).is_err());
    assert_eq!(read_record(&workspace, &id).expect("record"), Some(current));
}

#[cfg(target_os = "linux")]
#[test]
fn concurrent_restarts_publish_only_one_live_identity() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let pid = rustix::process::getpid();
    let current = Record {
        version: 1,
        pid: pid.as_raw_nonzero().get() as u32,
        start: identity(pid).expect("current process").start,
    };
    publish_record(
        &workspace,
        &id,
        &Record {
            start: 0,
            ..current
        },
    )
    .expect("old identity");
    let barrier = std::sync::Barrier::new(8);
    let published = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let workspace = Workspace::open(directory.path()).expect("workspace");
                    barrier.wait();
                    publish_record(&workspace, &id, &current).is_ok()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("worker"))
            .filter(|published| *published)
            .count()
    });
    assert_eq!(published, 1);
    assert_eq!(read_record(&workspace, &id).expect("record"), Some(current));
}

#[cfg(target_os = "linux")]
#[test]
fn retained_process_evidence_prevents_stale_record_replacement() {
    for suffix in [
        "cancel.json",
        "cancel-ack.json",
        "cancelled",
        "drain-failed",
        "capability.json",
    ] {
        let directory = tempfile::tempdir().expect("workspace");
        let workspace = Workspace::open(directory.path()).expect("open workspace");
        let id = Uuid::new_v4().to_string();
        let stale = Record {
            version: 1,
            pid: u32::MAX / 2,
            start: 1,
        };
        publish_record(&workspace, &id, &stale).expect("old identity");
        let evidence = directory
            .path()
            .join(RECORD_DIRECTORY)
            .join(format!("{id}.{suffix}"));
        std::fs::write(&evidence, b"retained").expect("retained evidence");
        assert!(
            publish_record(&workspace, &id, &stale).is_err(),
            "replaced {suffix}"
        );
        assert_eq!(
            std::fs::read(&evidence).expect("evidence remains"),
            b"retained"
        );
        assert_eq!(read_record(&workspace, &id).expect("record"), Some(stale));
    }
}

#[test]
fn invalid_process_records_are_preserved() {
    for bytes in [
        b"not JSON".as_slice(),
        br#"{"version":2,"pid":2147483647,"start":1}"#,
        br#"{"version":1,"pid":0,"start":1}"#,
    ] {
        let directory = tempfile::tempdir().expect("workspace");
        let workspace = Workspace::open(directory.path()).expect("open workspace");
        let id = Uuid::new_v4().to_string();
        let records = process_directory(&workspace).expect("process directory");
        let name = format!("{id}.json");
        records.write(&name, bytes).expect("invalid record");
        let replacement = Record {
            version: 1,
            pid: 1,
            start: 1,
        };
        assert!(publish_record(&workspace, &id, &replacement).is_err());
        assert_eq!(records.read(&name).expect("retained record"), bytes);
    }
}

#[cfg(target_os = "linux")]
fn gone_record(start: u64) -> Record {
    // Above any kernel pid_max: no live process can hold this identity.
    Record {
        version: 1,
        pid: i32::MAX as u32,
        start,
    }
}

#[cfg(target_os = "linux")]
fn plant(workspace: &Workspace, name: &str, record: &Record) {
    process_directory(workspace)
        .expect("process directory")
        .write(
            format!("{name}.json"),
            serde_json::to_vec(record).expect("record"),
        )
        .expect("planted record");
}

#[cfg(target_os = "linux")]
fn remaining(workspace: &Workspace, id: &str) -> Vec<String> {
    let mut names: Vec<_> = process_directory(workspace)
        .expect("process directory")
        .entries()
        .expect("entries")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with(id) && name != &format!("{id}.json"))
        .collect();
    names.sort();
    names
}

#[cfg(target_os = "linux")]
fn live_record() -> Record {
    let pid = rustix::process::getpid();
    Record {
        version: 1,
        pid: pid.as_raw_nonzero().get() as u32,
        start: identity(pid).expect("current process").start,
    }
}

/// Hosted, 27 November 2026: a cancelled copy left an acknowledged request,
/// its controller died, and every restart under the fixed ID was refused.
#[cfg(target_os = "linux")]
#[test]
fn restart_retires_acknowledged_cancellation_of_a_controller_that_is_gone() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let dead = gone_record(7);
    plant(&workspace, &id, &dead);
    plant(&workspace, &format!("{id}.cancel"), &dead);
    plant(&workspace, &format!("{id}.cancel-ack"), &dead);
    mark_cancelled(&workspace, &id).expect("pre-launch marker");
    let current = live_record();
    publish_record(&workspace, &id, &current).expect("restart after stale cancellation");
    assert_eq!(read_record(&workspace, &id).expect("record"), Some(current));
    assert!(remaining(&workspace, &id).is_empty());
    assert!(!cancelled(&workspace, &id).expect("marker"));
}

#[cfg(target_os = "linux")]
#[test]
fn restart_retires_unacknowledged_request_of_a_controller_that_is_gone() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let dead = gone_record(7);
    plant(&workspace, &id, &dead);
    plant(&workspace, &format!("{id}.cancel"), &dead);
    publish_record(&workspace, &id, &live_record()).expect("restart");
    assert!(remaining(&workspace, &id).is_empty());
}

/// The launcher removed the record but the waiting caller died before it read
/// the acknowledgement. The next controller must not read the old request,
/// which earlier releases treated as a forged identity and a failed drain.
#[cfg(target_os = "linux")]
#[test]
fn restart_retires_orphaned_cancellation_without_a_record() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let dead = gone_record(7);
    plant(&workspace, &format!("{id}.cancel"), &dead);
    plant(&workspace, &format!("{id}.cancel-ack"), &dead);
    publish_record(&workspace, &id, &live_record()).expect("restart");
    assert!(remaining(&workspace, &id).is_empty());
}

/// Earlier releases ended in this state: the restarted controller refused the
/// leftover request, marked its drain failed and kept its record.
#[cfg(target_os = "linux")]
#[test]
fn restart_retires_a_drain_failure_caused_by_an_earlier_controllers_request() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let earlier = gone_record(7);
    let previous = gone_record(8);
    plant(&workspace, &id, &previous);
    plant(&workspace, &format!("{id}.cancel"), &earlier);
    plant(&workspace, &format!("{id}.cancel-ack"), &earlier);
    mark_drain_failed(&workspace, &id).expect("drain failed");
    publish_record(&workspace, &id, &live_record()).expect("restart");
    let left = remaining(&workspace, &id);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].starts_with(&format!("{id}.drain-failed.retired-")));
    assert!(!drain_failed(&workspace, &id).expect("drain state"));
}

#[cfg(target_os = "linux")]
#[test]
fn restart_still_refuses_a_failed_drain_of_the_previous_controller() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let previous = gone_record(8);
    plant(&workspace, &id, &previous);
    plant(&workspace, &format!("{id}.cancel"), &previous);
    mark_drain_failed(&workspace, &id).expect("drain failed");
    let error = publish_record(&workspace, &id, &live_record()).expect_err("unverified drain");
    assert!(error.to_string().contains("drain-failed"), "{error:#}");
    assert_eq!(
        read_record(&workspace, &id).expect("record"),
        Some(previous)
    );
    assert_eq!(remaining(&workspace, &id).len(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn restart_refuses_a_request_naming_a_live_controller() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    let current = live_record();
    plant(&workspace, &id, &gone_record(7));
    plant(&workspace, &format!("{id}.cancel-ack"), &current);
    let error = publish_record(&workspace, &id, &current).expect_err("live identity");
    assert!(error.to_string().contains("cancel-ack.json"), "{error:#}");
    assert_eq!(remaining(&workspace, &id).len(), 1);
}

/// Without a published record, the marker still cancels the launch it raced.
#[cfg(target_os = "linux")]
#[test]
fn pre_launch_marker_survives_publication_without_a_previous_record() {
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = Workspace::open(directory.path()).expect("open workspace");
    let id = Uuid::new_v4().to_string();
    mark_cancelled(&workspace, &id).expect("pre-launch marker");
    publish_record(&workspace, &id, &live_record()).expect("first launch");
    assert!(cancelled(&workspace, &id).expect("marker"));
}
