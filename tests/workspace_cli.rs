//! Executable guest-helper contract, including real Linux process cancellation.

use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn helper(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kata-workspace"));
    command.arg("--root").arg(root);
    command
}

#[test]
fn protocol_is_available_without_opening_the_default_workspace() {
    let output = Command::new(env!("CARGO_BIN_EXE_kata-workspace"))
        .arg("protocol")
        .output()
        .expect("protocol");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"openshell-kata-workspace/1\n");
}

#[test]
fn unmanaged_docker_request_is_structured_and_acknowledgeable() {
    let root = tempfile::tempdir().expect("workspace");
    let output = helper(root.path())
        .args(["docker", "info"])
        .env_remove("OPENSHELL_WORKSPACE_COMMAND_ID")
        .env_remove("OPENSHELL_WORKSPACE_ROOT")
        .output()
        .expect("request Docker");
    assert_eq!(output.status.code(), Some(125));
    let pending = helper(root.path())
        .arg("capabilities")
        .output()
        .expect("pending requests");
    let requests: Vec<serde_json::Value> =
        serde_json::from_slice(&pending.stdout).expect("requests");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["capability"], "docker");
    let id = requests[0]["command_id"].as_str().expect("command UUID");
    assert!(uuid::Uuid::parse_str(id).is_ok());
    assert!(
        helper(root.path())
            .args(["capability-ack", id])
            .status()
            .expect("acknowledge")
            .success()
    );
    assert_eq!(
        helper(root.path())
            .arg("capabilities")
            .output()
            .expect("cleared")
            .stdout,
        b"[]\n"
    );
}

#[test]
fn cli_files_preserve_binary_bytes_missing_status_and_removal_flags() {
    let root = tempfile::tempdir().expect("workspace");
    let bytes = b"binary\0file\xff";
    let mut writer = helper(root.path())
        .args(["write", "/sandbox/tree/file"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("write helper");
    let mut input = writer.stdin.take().expect("stdin");
    input
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .expect("frame length");
    input.write_all(bytes).expect("frame bytes");
    input.write_all(&[0; 4]).expect("terminator");
    input.write_all(&Sha256::digest(bytes)).expect("digest");
    drop(input);
    let written = writer.wait_with_output().expect("writer result");
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let output = helper(root.path())
        .args(["read", "/sandbox/tree/file"])
        .output()
        .expect("read helper");
    assert!(output.status.success());
    assert_eq!(output.stdout, bytes);
    assert!(
        helper(root.path())
            .args(["remove", "/sandbox/tree", "true", "false"])
            .status()
            .expect("remove helper")
            .success()
    );
    assert_eq!(
        helper(root.path())
            .args(["read", "/sandbox/tree/file"])
            .output()
            .expect("missing helper")
            .status
            .code(),
        Some(66)
    );
    assert!(
        helper(root.path())
            .args(["remove", "/sandbox/missing", "false", "true"])
            .status()
            .expect("force helper")
            .success()
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        process::Child,
        thread,
        time::{Duration, Instant},
    };
    use uuid::Uuid;

    fn wait_for(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !path.exists() {
            assert!(Instant::now() < deadline, "waiting for {}", path.display());
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn spawn(root: &Path, id: &str, args: &[&str]) -> Child {
        helper(root)
            .args([
                "run",
                id,
                &serde_json::to_string(args).expect("encode argv"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run helper")
    }

    #[test]
    fn run_preserves_stdin_stdout_stderr_and_nonzero_exit() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let mut child = spawn(
            root.path(),
            &id,
            &["sh", "-c", "cat; printf 'diagnostic' >&2; exit 23"],
        );
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(b"input\0bytes")
            .expect("send stdin");
        let output = child.wait_with_output().expect("result");
        assert_eq!(
            output.status.code(),
            Some(23),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"input\0bytes");
        assert_eq!(output.stderr, b"diagnostic");
        assert!(
            !root
                .path()
                .join(format!(".system-processes/{id}.json"))
                .exists()
        );
    }

    #[test]
    fn run_restarts_after_abrupt_controller_exit() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let record_path = root.path().join(format!(".system-processes/{id}.json"));
        let mut child = spawn(root.path(), &id, &["sleep", "60"]);
        wait_for(&record_path);
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(&record_path).expect("record")).expect("JSON");
        let pid = record["pid"].as_u64().expect("controller PID");
        child.kill().expect("stop launch parent without cleanup");
        child.wait().expect("reap launch parent");
        let controller = rustix::process::Pid::from_raw(i32::try_from(pid).expect("PID range"))
            .expect("controller PID");
        rustix::process::kill_process_group(controller, rustix::process::Signal::KILL)
            .expect("stop owned controller session");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(Instant::now() < deadline, "controller was not reaped");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            record_path.exists(),
            "abrupt exit must retain the old record"
        );
        let output = spawn(root.path(), &id, &["printf", "restarted"])
            .wait_with_output()
            .expect("restart same command UUID");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"restarted");
        assert!(
            !record_path.exists(),
            "completed restart cleans its own record"
        );
    }

    fn evidence(root: &Path, id: &str) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(root.join(".system-processes"))
            .expect("process records")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(id))
            .collect();
        names.sort();
        names
    }

    /// Hosted, 27 November 2026: a cancelled copy left an acknowledged cancel
    /// request, its controller and its caller died, and every restart under the
    /// fixed command ID failed with "retained cancel.json evidence".
    #[test]
    fn restart_after_a_cancelled_controller_died_with_its_evidence() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let records = root.path().join(".system-processes");
        let record_path = records.join(format!("{id}.json"));
        let mut child = spawn(root.path(), &id, &["sleep", "60"]);
        wait_for(&record_path);
        let record = fs::read(&record_path).expect("record");
        let pid = serde_json::from_slice::<serde_json::Value>(&record).expect("JSON")["pid"]
            .as_u64()
            .expect("controller PID");
        child.kill().expect("stop launch parent without cleanup");
        child.wait().expect("reap launch parent");
        let controller = rustix::process::Pid::from_raw(i32::try_from(pid).expect("PID range"))
            .expect("controller PID");
        rustix::process::kill_process_group(controller, rustix::process::Signal::KILL)
            .expect("stop owned controller session");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(Instant::now() < deadline, "controller was not reaped");
            thread::sleep(Duration::from_millis(10));
        }
        // The request and acknowledgement that controller answered before it died.
        fs::write(records.join(format!("{id}.cancel.json")), &record).expect("request");
        fs::write(records.join(format!("{id}.cancel-ack.json")), &record).expect("ack");
        let output = spawn(root.path(), &id, &["printf", "restarted"])
            .wait_with_output()
            .expect("restart same command UUID");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"restarted");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("retired cancellation evidence"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(evidence(root.path(), &id), Vec::<String>::new());
    }

    #[test]
    fn a_cancelled_run_clears_its_own_evidence_and_restarts() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let record_path = root.path().join(format!(".system-processes/{id}.json"));
        let child = spawn(root.path(), &id, &["sleep", "60"]);
        wait_for(&record_path);
        let cancel = helper(root.path())
            .args(["kill", &id])
            .output()
            .expect("cancel");
        assert!(
            cancel.status.success(),
            "{}",
            String::from_utf8_lossy(&cancel.stderr)
        );
        let output = child.wait_with_output().expect("cancelled run");
        assert_eq!(output.status.code(), Some(137));
        assert_eq!(evidence(root.path(), &id), Vec::<String>::new());
        let output = spawn(root.path(), &id, &["printf", "restarted"])
            .wait_with_output()
            .expect("restart same command UUID");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"restarted");
    }

    #[test]
    fn a_pre_launch_cancellation_cancels_one_launch_not_every_restart() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        assert!(
            helper(root.path())
                .args(["kill", &id])
                .status()
                .expect("early cancellation")
                .success()
        );
        let first = spawn(root.path(), &id, &["printf", "first"])
            .wait_with_output()
            .expect("cancelled launch");
        assert_eq!(first.status.code(), Some(137));
        assert!(first.stdout.is_empty());
        let second = spawn(root.path(), &id, &["printf", "second"])
            .wait_with_output()
            .expect("restart");
        assert!(
            second.status.success(),
            "{}",
            String::from_utf8_lossy(&second.stderr)
        );
        assert_eq!(second.stdout, b"second");
    }

    #[test]
    fn cancellation_rejects_modified_identity_then_kills_the_exact_session() {
        let root = tempfile::tempdir().expect("workspace");
        let marker = root.path().join("descendant-pid");
        let id = Uuid::new_v4().to_string();
        let child = spawn(
            root.path(),
            &id,
            &[
                "sh",
                "-c",
                "sleep 60 & printf '%s' \"$!\" > \"$1\"; wait",
                "sh",
                marker.to_str().expect("path"),
            ],
        );
        let record_path = root.path().join(format!(".system-processes/{id}.json"));
        wait_for(&marker);
        wait_for(&record_path);
        let original = fs::read(&record_path).expect("record");
        let mut forged: serde_json::Value = serde_json::from_slice(&original).expect("record JSON");
        forged["start"] = (forged["start"].as_u64().expect("start") + 1).into();
        fs::write(
            &record_path,
            serde_json::to_vec(&forged).expect("forged record"),
        )
        .expect("tamper");
        assert!(
            !helper(root.path())
                .args(["kill", &id])
                .output()
                .expect("reject forged identity")
                .status
                .success()
        );
        fs::write(&record_path, original).expect("restore record");
        let killed = helper(root.path())
            .args(["kill", &id])
            .output()
            .expect("kill exact session");
        assert!(
            killed.status.success(),
            "{}",
            String::from_utf8_lossy(&killed.stderr)
        );
        let output = child.wait_with_output().expect("cancelled command");
        assert_eq!(
            output.status.code(),
            Some(137),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!record_path.exists());
        let descendant = fs::read_to_string(marker).expect("descendant PID");
        let stat = fs::read_to_string(format!("/proc/{descendant}/stat"));
        if let Ok(stat) = stat {
            assert_eq!(
                stat.rsplit_once(')')
                    .expect("stat")
                    .1
                    .split_whitespace()
                    .next(),
                Some("Z"),
                "descendant still executing: {stat}"
            );
        }
        assert!(
            helper(root.path())
                .args(["kill", &id])
                .output()
                .expect("idempotent kill")
                .status
                .success()
        );
    }

    #[test]
    fn cancellation_drains_detached_double_fork_descendants() {
        let root = tempfile::tempdir().expect("workspace");
        let marker = root.path().join("detached-pid");
        let id = Uuid::new_v4().to_string();
        let child = spawn(
            root.path(),
            &id,
            &[
                "sh",
                "-c",
                r#"setsid sh -c 'sleep 60 & echo $! > "$1"' sh "$1"; sleep 60"#,
                "sh",
                marker.to_str().expect("path"),
            ],
        );
        wait_for(&marker);
        let descendant = fs::read_to_string(&marker).expect("detached PID");
        let output = helper(root.path())
            .args(["kill", &id])
            .output()
            .expect("cancel");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = child.wait_with_output().expect("drained controller");
        assert_eq!(
            output.status.code(),
            Some(137),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !std::path::Path::new(&format!("/proc/{}", descendant.trim())).exists(),
            "detached descendant must be reaped before cancellation succeeds"
        );
    }

    fn stat_fields(pid: &str) -> Option<Vec<String>> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, fields) = stat.rsplit_once(')')?;
        Some(fields.split_whitespace().map(str::to_owned).collect())
    }

    #[test]
    fn controller_reaps_killed_orphans_and_keeps_its_command_exit_code() {
        let root = tempfile::tempdir().expect("workspace");
        let marker = root.path().join("orphan-pid");
        let finish = root.path().join("finish");
        let id = Uuid::new_v4().to_string();
        // The inner shell exits at once, so its background sleep is orphaned
        // and adopted by the controller, which is the session's subreaper.
        let child = spawn(
            root.path(),
            &id,
            &[
                "sh",
                "-c",
                r#"sh -c 'sleep 60 & echo $! > "$1"' sh "$1"
while [ ! -e "$2" ]; do sleep 0.05; done
exit 7"#,
                "sh",
                marker.to_str().expect("path"),
                finish.to_str().expect("path"),
            ],
        );
        let record_path = root.path().join(format!(".system-processes/{id}.json"));
        wait_for(&marker);
        wait_for(&record_path);
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(&record_path).expect("record")).expect("JSON");
        let controller = record["pid"].as_u64().expect("controller PID").to_string();
        let orphan = fs::read_to_string(&marker).expect("orphan PID");
        let orphan = orphan.trim();
        let deadline = Instant::now() + Duration::from_secs(10);
        while stat_fields(orphan).expect("orphan running")[1] != controller {
            assert!(Instant::now() < deadline, "orphan was not adopted");
            thread::sleep(Duration::from_millis(10));
        }
        rustix::process::kill_process(
            rustix::process::Pid::from_raw(orphan.parse().expect("PID")).expect("PID"),
            rustix::process::Signal::KILL,
        )
        .expect("kill orphan");
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Some(fields) = stat_fields(orphan) {
            assert!(
                Instant::now() < deadline,
                "killed orphan remains in state {}",
                fields[0]
            );
            thread::sleep(Duration::from_millis(10));
        }
        fs::write(&finish, b"").expect("let command finish");
        let output = child.wait_with_output().expect("command result");
        assert_eq!(
            output.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn forged_cancel_request_never_acknowledges_or_becomes_quiescent() {
        let root = tempfile::tempdir().expect("workspace");
        let marker = root.path().join("ready");
        let id = Uuid::new_v4().to_string();
        let child = spawn(
            root.path(),
            &id,
            &[
                "sh",
                "-c",
                "touch \"$1\"; sleep 0.3",
                "sh",
                marker.to_str().expect("path"),
            ],
        );
        wait_for(&marker);
        let directory = root.path().join(".system-processes");
        let mut record: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.join(format!("{id}.json"))).expect("record"),
        )
        .expect("record JSON");
        record["start"] = (record["start"].as_u64().expect("start") + 1).into();
        fs::write(
            directory.join(format!("{id}.cancel.json")),
            serde_json::to_vec(&record).expect("request"),
        )
        .expect("forged request");
        let output = child
            .wait_with_output()
            .expect("controller rejected request");
        assert!(!output.status.success());
        assert!(!directory.join(format!("{id}.cancel-ack.json")).exists());
        assert!(directory.join(format!("{id}.drain-failed")).exists());
        assert!(
            !helper(root.path())
                .arg("quiesce")
                .output()
                .expect("quiescence check")
                .status
                .success()
        );
    }

    #[test]
    fn holder_exits_only_for_its_retained_identity() {
        for forged in [false, true] {
            let root = tempfile::tempdir().expect("workspace");
            let id = Uuid::new_v4().to_string();
            let child = helper(root.path())
                .args(["hold", &id])
                .spawn()
                .expect("holder");
            let directory = root.path().join(".system-processes");
            let path = directory.join(format!("{id}.hold.json"));
            wait_for(&path);
            let mut record: serde_json::Value =
                serde_json::from_slice(&fs::read(path).expect("holder identity")).expect("JSON");
            if forged {
                record["start"] = (record["start"].as_u64().expect("start") + 1).into();
            }
            fs::write(
                directory.join(format!("{id}.hold-exit.json")),
                serde_json::to_vec(&record).expect("request"),
            )
            .expect("stop request");
            let output = child.wait_with_output().expect("stopped holder");
            assert_eq!(output.status.success(), !forged);
            if !forged {
                assert!(!directory.join(format!("{id}.hold.json")).exists());
                assert!(!directory.join(format!("{id}.hold-exit.json")).exists());
            }
        }
    }

    #[test]
    fn a_forged_holder_record_cannot_exempt_a_live_writer_from_export() {
        let root = tempfile::tempdir().expect("workspace");
        let directory = root.path().join(".system-processes");
        fs::create_dir(&directory).expect("control directory");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("private control directory");
        let mut writer = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("unmanaged process");
        let stat =
            fs::read_to_string(format!("/proc/{}/stat", writer.id())).expect("kernel identity");
        let start = stat
            .rsplit_once(')')
            .expect("stat")
            .1
            .split_whitespace()
            .nth(19)
            .expect("start")
            .parse::<u64>()
            .expect("numeric start");
        let id = Uuid::new_v4().to_string();
        fs::write(
            directory.join(format!("{id}.hold.json")),
            serde_json::to_vec(&serde_json::json!({"version":1,"pid":writer.id(),"start":start}))
                .expect("record"),
        )
        .expect("forged holder record");
        let output = helper(root.path())
            .arg("quiesce-export")
            .output()
            .expect("export attempt");
        let still_live = writer.try_wait().expect("process status").is_none();
        writer.kill().expect("clean up owned process");
        writer.wait().expect("reap owned process");
        assert!(
            still_live,
            "helper must never signal a record-selected unrelated process"
        );
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "no archive before quiescence");
        assert!(String::from_utf8_lossy(&output.stderr).contains("untracked live process"));
    }

    /// Run inside an isolated PID namespace, as in the normal gateway guest.
    #[test]
    #[ignore = "requires isolated PID namespace; run in a test container or normal gateway guest"]
    fn quiescent_export_keeps_the_canonical_holder_alive() {
        let root = tempfile::tempdir().expect("workspace");
        fs::write(root.path().join("retained"), b"workspace bytes").expect("content");
        let id = Uuid::new_v4().to_string();
        let mut child = Command::new("sh")
            .args(["-c", "\"$1\" --root \"$2\" run \"$3\" '[\"true\"]'; exec \"$1\" --root \"$2\" hold \"$3\"", "sh"])
            .arg(env!("CARGO_BIN_EXE_kata-workspace"))
            .arg(root.path())
            .arg(&id)
            .spawn()
            .expect("canonical workload wrapper");
        let record_path = root
            .path()
            .join(format!(".system-processes/{id}.hold.json"));
        wait_for(&record_path);

        let writer_id = Uuid::new_v4().to_string();
        let marker = root.path().join("writer-ready");
        let writer = spawn(
            root.path(),
            &writer_id,
            &[
                "sh",
                "-c",
                "touch \"$1\"; while :; do sleep 1; done",
                "sh",
                marker.to_str().expect("marker path"),
            ],
        );
        wait_for(&marker);
        let first = helper(root.path())
            .arg("quiesce-export")
            .output()
            .expect("first export");
        let stopped_writer = writer.wait_with_output().expect("managed writer stopped");
        assert_eq!(stopped_writer.status.code(), Some(137));
        let alive = child.try_wait().expect("holder status").is_none();
        let second = helper(root.path())
            .arg("export")
            .output()
            .expect("repeated export");
        let state = fs::read_to_string(format!("/proc/{}/stat", child.id())).expect("holder state");
        assert_eq!(
            state
                .rsplit_once(')')
                .expect("stat")
                .1
                .split_whitespace()
                .next(),
            Some("T")
        );
        assert!(
            helper(root.path())
                .arg("thaw")
                .status()
                .expect("thaw")
                .success()
        );
        let after = fs::read_to_string(format!("/proc/{}/stat", child.id()))
            .expect("holder state after thaw");
        assert_eq!(
            after
                .rsplit_once(')')
                .expect("stat")
                .1
                .split_whitespace()
                .next(),
            Some("T")
        );
        child.kill().expect("stop owned frozen holder");
        child.wait().expect("reap holder");
        let mut restarted = helper(root.path())
            .args(["hold", &id])
            .spawn()
            .expect("restart holder");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let current: serde_json::Value =
                serde_json::from_slice(&fs::read(&record_path).expect("holder record"))
                    .expect("record JSON");
            if current["pid"].as_u64() == Some(u64::from(restarted.id())) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "stale holder record was not replaced"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let resumed = helper(root.path())
            .arg("quiesce-export")
            .output()
            .expect("export after restart");
        restarted.kill().expect("stop restarted holder");
        restarted.wait().expect("reap restarted holder");
        assert!(
            resumed.status.success(),
            "{}",
            String::from_utf8_lossy(&resumed.stderr)
        );
        assert_eq!(first.stdout, resumed.stdout);
        assert!(alive, "quiescence must preserve the sandbox main holder");
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert!(
            second.status.success(),
            "{}",
            String::from_utf8_lossy(&second.stderr)
        );
        assert!(!first.stdout.is_empty());
        assert_eq!(first.stdout, second.stdout);
        assert_eq!(
            fs::read(root.path().join("retained")).expect("retained content"),
            b"workspace bytes"
        );
    }

    #[test]
    fn cancellation_before_record_publication_prevents_later_execution() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let cancelled = helper(root.path())
            .args(["kill", &id])
            .output()
            .expect("early cancellation");
        assert!(
            cancelled.status.success(),
            "{}",
            String::from_utf8_lossy(&cancelled.stderr)
        );
        let child = spawn(root.path(), &id, &["sh", "-c", "printf 'must not execute'"]);
        let output = child.wait_with_output().expect("cancelled before start");
        assert_eq!(
            output.status.code(),
            Some(137),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "command ran after cancellation");
    }

    #[test]
    fn nested_docker_request_interrupts_without_replaying_or_running_later_commands() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let child = spawn(
            root.path(),
            &id,
            &[
                "sh",
                "-c",
                "printf before; \"$1\" docker info; printf after",
                "sh",
                env!("CARGO_BIN_EXE_kata-workspace"),
            ],
        );
        let output = child.wait_with_output().expect("Docker request");
        assert_eq!(
            output.status.code(),
            Some(125),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"before");
        let request = helper(root.path())
            .args(["capability", &id])
            .output()
            .expect("capability query");
        assert!(request.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&request.stdout).expect("request JSON"),
            serde_json::json!({"version":1,"capability":"docker","command_id":id})
        );
        let pending = helper(root.path())
            .arg("capabilities")
            .output()
            .expect("pending requests");
        assert_eq!(
            serde_json::from_slice::<Vec<serde_json::Value>>(&pending.stdout)
                .expect("requests")
                .len(),
            1
        );
        let replay = spawn(root.path(), &id, &["sh", "-c", "printf replayed"])
            .wait_with_output()
            .expect("same operation");
        assert_eq!(replay.status.code(), Some(125));
        assert!(replay.stdout.is_empty(), "interrupted command was replayed");
        assert!(
            helper(root.path())
                .args(["capability-ack", &id])
                .status()
                .expect("acknowledge")
                .success()
        );
        assert_eq!(
            helper(root.path())
                .args(["capability", &id])
                .output()
                .expect("query acknowledged")
                .stdout,
            b"null\n"
        );
    }

    fn controller(root: &Path, id: &str) -> rustix::process::Pid {
        let record_path = root.join(format!(".system-processes/{id}.json"));
        wait_for(&record_path);
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(&record_path).expect("record")).expect("JSON");
        let pid = record["pid"].as_u64().expect("controller PID");
        rustix::process::Pid::from_raw(i32::try_from(pid).expect("PID range"))
            .expect("controller PID")
    }

    fn cancel_in_background(root: &Path, id: &str) -> Child {
        helper(root)
            .args(["kill", id])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cancel")
    }

    /// Foundry, 1 December 2026: an out-of-memory size step-up quiesced a
    /// thread sandbox whose coding session runs beneath the boot command, both
    /// through this helper. The boot command's controller stopped its whole
    /// subtree, the coding session's controller with it, before that
    /// controller acknowledged, and the cancel of the coding session failed
    /// after 12 s with "workspace cancellation was not acknowledged".
    #[test]
    fn cancel_of_a_nested_command_completes_when_its_outer_command_stops_it() {
        let root = tempfile::tempdir().expect("workspace");
        let outer = Uuid::new_v4().to_string();
        let inner = Uuid::new_v4().to_string();
        let inner_command = serde_json::to_string(&["sleep", "60"]).expect("argv");
        let child = spawn(
            root.path(),
            &outer,
            &[
                "sh",
                "-c",
                "\"$1\" --root \"$2\" run \"$3\" \"$4\"",
                "sh",
                env!("CARGO_BIN_EXE_kata-workspace"),
                root.path().to_str().expect("path"),
                &inner,
                &inner_command,
            ],
        );
        let nested = controller(root.path(), &inner);
        // The nested controller loses the race: it cannot answer before the
        // outer controller stops it.
        rustix::process::kill_process(nested, rustix::process::Signal::STOP)
            .expect("hold nested controller");
        let started = Instant::now();
        let cancel = cancel_in_background(root.path(), &inner);
        thread::sleep(Duration::from_millis(200));
        // Quiescence stops the outer command exactly as this cancel does.
        let stop = helper(root.path())
            .args(["kill", &outer])
            .output()
            .expect("stop outer command");
        assert!(
            stop.status.success(),
            "{}",
            String::from_utf8_lossy(&stop.stderr)
        );
        let cancel = cancel.wait_with_output().expect("nested cancel");
        assert!(
            cancel.status.success(),
            "{}",
            String::from_utf8_lossy(&cancel.stderr)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "cancel waited for an answer that could not come: {:?}",
            started.elapsed()
        );
        let records = root.path().join(".system-processes");
        for suffix in ["cancel.json", "cancel-ack.json"] {
            assert!(!records.join(format!("{inner}.{suffix}")).exists());
        }
        let output = child.wait_with_output().expect("outer run");
        assert_eq!(output.status.code(), Some(137));
    }

    /// A controller that exits unanswered does not by itself prove its command
    /// stopped: while any process of the command remains, the cancel fails.
    #[test]
    fn cancel_still_fails_while_a_process_of_its_command_survives_the_controller() {
        let root = tempfile::tempdir().expect("workspace");
        let id = Uuid::new_v4().to_string();
        let marker = root.path().join("survivor");
        let mut child = spawn(
            root.path(),
            &id,
            &[
                "sh",
                "-c",
                "sleep 60 & printf '%s' \"$!\" > \"$1\"; wait",
                "sh",
                marker.to_str().expect("path"),
            ],
        );
        let pid = controller(root.path(), &id);
        wait_for(&marker);
        rustix::process::kill_process(pid, rustix::process::Signal::STOP).expect("hold controller");
        let cancel = cancel_in_background(root.path(), &id);
        thread::sleep(Duration::from_millis(200));
        // Only the controller ends; its command and descendant survive it.
        rustix::process::kill_process(pid, rustix::process::Signal::KILL)
            .expect("end controller alone");
        let cancel = cancel.wait_with_output().expect("cancel");
        assert!(!cancel.status.success());
        assert!(
            String::from_utf8_lossy(&cancel.stderr).contains("not acknowledged"),
            "{}",
            String::from_utf8_lossy(&cancel.stderr)
        );
        rustix::process::kill_process_group(pid, rustix::process::Signal::KILL)
            .expect("stop survivors");
        child.kill().ok();
        child.wait().expect("reap launch parent");
    }
}
