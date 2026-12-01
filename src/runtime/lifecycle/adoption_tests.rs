use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One fake `/proc/<pid>` entry: its status lines and its stat line.
fn process(proc: &Path, pid: u32, uid: u32, state: &str, ppid: u32, nspid: &str, stat: &str) {
    let dir = proc.join(pid.to_string());
    std::fs::create_dir_all(&dir).expect("process directory");
    let mut status =
        format!("Name:\tx\nState:\t{state} (x)\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n");
    if !nspid.is_empty() {
        status.push_str(&format!("NSpid:\t{nspid}\n"));
    }
    std::fs::write(dir.join("status"), status).expect("status");
    std::fs::write(dir.join("stat"), format!("{stat}\n")).expect("stat");
}

fn script(mode: &str, proc: &Path, uid: u32, rounds: u32, spare: &[&str]) -> std::process::Output {
    Command::new("/bin/sh")
        .arg("-c")
        .arg(END_GENERATION)
        .arg("end-generation")
        .args([
            mode,
            proc.to_str().expect("path"),
            &uid.to_string(),
            &rounds.to_string(),
        ])
        .args(spare)
        .output()
        .expect("guest script")
}

#[test]
fn the_guest_script_ends_only_the_sandbox_users_own_namespace_processes() {
    let files = tempfile::tempdir().expect("fixture");
    let proc = files.path();
    // The previous main and a detached command (its own session, reparented to init).
    process(
        proc,
        9000101,
        1000,
        "S",
        90,
        "9000101",
        "9000101 (main) S 90 9000101 9000101 0",
    );
    process(
        proc,
        9000102,
        1000,
        "S",
        1,
        "9000102",
        "9000102 (detached loop) S 1 9000102 9000102 0",
    );
    // A comm holding ") " must not shift the session field.
    process(
        proc,
        9000103,
        1000,
        "S",
        1,
        "9000103",
        "9000103 (a) 9 9 9 b) S 1 9000103 9000103 0",
    );
    // A `--user 1000` container process and a root container process.
    process(
        proc,
        9000104,
        1000,
        "S",
        9000080,
        "9000104\t1",
        "9000104 (app) S 9000080 9000104 9000104 0",
    );
    process(
        proc,
        9000105,
        0,
        "S",
        9000080,
        "9000105\t1",
        "9000105 (db) S 9000080 9000105 9000105 0",
    );
    // Root services and the guest init.
    process(proc, 1, 0, "S", 0, "1", "1 (init) S 0 1 1 0");
    process(
        proc,
        9000080,
        0,
        "S",
        1,
        "9000080",
        "9000080 (containerd-shim) S 1 9000080 9000080 0",
    );
    // A zombie, and a process in a session the caller spares (a holder's).
    process(
        proc,
        9000106,
        1000,
        "Z",
        1,
        "9000106",
        "9000106 (gone) Z 1 9000106 9000106 0",
    );
    process(
        proc,
        9000107,
        1000,
        "S",
        1,
        "9000107",
        "9000107 (holder) S 1 77 77 0",
    );
    process(
        proc,
        9000108,
        1000,
        "S",
        9000107,
        "9000108",
        "9000108 (main) S 9000107 77 77 0",
    );

    let listed = script("list", proc, 1000, 1, &["77"]);
    assert!(listed.status.success(), "{listed:?}");
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout).trim(),
        "9000101 9000102 9000103"
    );

    let unspared = script("list", proc, 1000, 1, &[]);
    assert_eq!(
        String::from_utf8_lossy(&unspared.stdout).trim(),
        "9000101 9000102 9000103 9000107 9000108",
        "without a spared session the holder's processes are targets"
    );
    let root = script("list", proc, 0, 1, &[]);
    assert_eq!(
        String::from_utf8_lossy(&root.stdout).trim(),
        "1 9000080",
        "it only ever names the given user's processes in the guest's own namespace"
    );
}

#[test]
fn the_guest_script_refuses_a_process_it_cannot_place_or_a_survivor() {
    let files = tempfile::tempdir().expect("fixture");
    let proc = files.path();
    process(
        proc,
        9000101,
        1000,
        "S",
        1,
        "",
        "9000101 (old kernel) S 1 9000101 9000101 0",
    );
    let unknown = script("list", proc, 1000, 1, &[]);
    assert_eq!(unknown.status.code(), Some(3), "{unknown:?}");
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("no PID namespace"));

    std::fs::remove_dir_all(proc.join("9000101")).expect("remove");
    // Not a real process: it never goes away, as a process that survives SIGKILL.
    process(
        proc,
        9_999_999,
        1000,
        "S",
        1,
        "9999999",
        "9999999 (stuck) S 1 9999999 9999999 0",
    );
    let survived = script("end", proc, 1000, 1, &[]);
    assert_eq!(survived.status.code(), Some(4), "{survived:?}");
    assert!(String::from_utf8_lossy(&survived.stderr).contains("survived: 9999999"));

    for arguments in [
        ["kill", "1000", "1"],
        ["end", "x", "1"],
        ["end", "1000", ""],
    ] {
        let bad = Command::new("/bin/sh")
            .arg("-c")
            .arg(END_GENERATION)
            .arg("end-generation")
            .arg(arguments[0])
            .arg(proc)
            .args(&arguments[1..])
            .output()
            .expect("guest script");
        assert_eq!(bad.status.code(), Some(2), "{arguments:?}");
    }
}

#[test]
fn the_guest_command_quotes_the_script_once() {
    assert!(
        !END_GENERATION.contains('\''),
        "the script is wrapped in single quotes for the guest shell"
    );
    let command = end_generation_command(&[]);
    assert!(command.starts_with("exec /bin/sh -c '"));
    assert!(command.ends_with("' end-generation end /proc \"$(id -u)\" 10"));
    assert!(end_generation_command(&[77, 78]).ends_with(" 10 77 78"));
}

/// Real processes behind a fake `/proc` that lists only them, so the kill can
/// never reach anything else on the test host.
#[cfg(target_os = "linux")]
#[test]
fn the_guest_script_kills_real_targets_and_spares_a_listed_session() {
    use std::os::unix::fs::MetadataExt;
    let files = tempfile::tempdir().expect("fixture");
    let proc = files.path();
    let uid = std::fs::metadata("/proc/self").expect("self").uid();
    let mut target = Command::new("sleep").arg("60").spawn().expect("target");
    let mut holder = Command::new("setsid")
        .args(["sleep", "60"])
        .spawn()
        .expect("holder");
    std::thread::sleep(Duration::from_millis(200));
    for child in [&target, &holder] {
        std::os::unix::fs::symlink(
            format!("/proc/{}", child.id()),
            proc.join(child.id().to_string()),
        )
        .expect("link");
    }
    let ended = script("end", proc, uid, 5, &[&holder.id().to_string()]);
    assert!(ended.status.success(), "{ended:?}");
    assert_eq!(
        String::from_utf8_lossy(&ended.stdout).trim(),
        format!("ended: {}", target.id())
    );
    let status = target.wait().expect("target status");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
    assert!(
        holder.try_wait().expect("holder").is_none(),
        "the spared session keeps running"
    );
    holder.kill().expect("end holder");
    let _ = holder.wait();
}

/// A stand-in for every host `ssh`: the tunnel master, its control checks and
/// guest sessions. Flags in its directory choose how each one answers.
fn fake_ssh(directory: &Path) -> PathBuf {
    let ssh = directory.join("ssh");
    let log = directory.join("ssh.log");
    let flags = directory.display();
    std::fs::write(
        &ssh,
        format!(
            r#"#!/bin/sh
printf '%s' "$*" | tr '\n' ' ' >> '{log}'; echo >> '{log}'
for last; do :; done
case " $* " in
  *" -O check "*) [ -e '{flags}/alive' ] && exit 0; echo "Control socket connect: Connection refused" >&2; exit 255 ;;
  *" -M "*) [ -e '{flags}/no-master' ] && {{ echo "bind: Address in use" >&2; exit 255; }}; touch '{flags}/alive'; exit 0 ;;
esac
[ -e '{flags}/exec-hang' ] && exec sleep 30
if [ ! -e '{flags}/alive' ] || [ -e '{flags}/exec-refused' ]; then
  echo "ssh: connect to host 127.0.0.1 port 2222: Connection refused" >&2; exit 255
fi
case $last in
  "printf exec-ok") printf exec-ok ;;
  "exec /bin/sh -c "*) [ -e '{flags}/survivor' ] && {{ echo "end-generation: processes survived: 42" >&2; exit 4; }}; echo "ended: 101 102" ;;
  *) exit 127 ;;
esac
"#,
            log = log.display()
        ),
    )
    .expect("fake ssh");
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).expect("mode");
    ssh
}

fn calls(directory: &Path) -> Vec<String> {
    std::fs::read_to_string(directory.join("ssh.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn adoption_reopens_the_dead_tunnel_then_ends_the_generation_through_it() {
    let (files, state, _settings, node, record, _document) = super::super::reboot_tests::fixture();
    let node = node.test_ssh(fake_ssh(files.path()));
    let guest = reach(&node, &state, "one", &record)
        .await
        .expect("tunnel reopened and exec proven");
    let ended = end_previous_generation(&node, &guest)
        .await
        .expect("previous generation ended");
    assert_eq!(ended, "ended: 101 102");
    let made = calls(files.path());
    let master = format!("-L 127.0.0.1:2222:{}:22", record.attachment.guest_ip);
    assert!(made[0].contains("-O check"), "{made:?}");
    assert!(
        made[1].contains(" -M ") && made[1].contains(&master),
        "{made:?}"
    );
    assert!(made[2].ends_with("printf exec-ok"), "{made:?}");
    assert!(made[3].contains("end-generation end /proc"), "{made:?}");
    assert_eq!(made.len(), 4);

    // Verification proves exec through the live tunnel and nothing else.
    prove_reachable(&node, &record).await.expect("verify");
    let again = calls(files.path());
    assert!(again[4].ends_with("printf exec-ok"), "{again:?}");
    assert_eq!(again.len(), 5);
}

/// A tunnel that dies after adoption fails the next verification, which is
/// never healed by reopening it: the guest is stopped, or kept again only
/// through a fresh adoption that also ends what ran meanwhile.
#[tokio::test]
async fn verify_fails_when_the_tunnel_died_after_adoption_and_does_not_reopen_it() {
    let (files, state, _settings, node, record, _document) = super::super::reboot_tests::fixture();
    let node = node.test_ssh(fake_ssh(files.path()));
    reach(&node, &state, "one", &record)
        .await
        .expect("adopted with a reopened tunnel");
    prove_reachable(&node, &record)
        .await
        .expect("verify passes");
    std::fs::remove_file(files.path().join("alive")).expect("tunnel dies");
    let before = calls(files.path()).len();
    let error = prove_reachable(&node, &record)
        .await
        .expect_err("verify fails without the tunnel");
    assert!(
        format!("{error:#}").contains("no command ran in the guest through its host tunnel"),
        "{error:#}"
    );
    let after = calls(files.path());
    assert!(
        after[before..].iter().all(|call| !call.contains(" -M ")),
        "verification never reopens the tunnel: {after:?}"
    );
}

#[tokio::test]
async fn adoption_fails_visibly_when_the_tunnel_exec_or_the_kill_fails() {
    for flag in ["no-master", "exec-refused"] {
        let (files, state, _settings, node, record, _document) =
            super::super::reboot_tests::fixture();
        std::fs::write(files.path().join(flag), "").expect("flag");
        let node = node.test_ssh(fake_ssh(files.path()));
        let error = reach(&node, &state, "one", &record)
            .await
            .expect_err("unreachable guest fails adoption and verify");
        let message = format!("{error:#}");
        let expected = if flag == "no-master" {
            "reopening the host tunnel"
        } else {
            "no command ran in the guest through its host tunnel"
        };
        assert!(message.contains(expected), "{flag}: {message}");
        assert!(
            !calls(files.path())
                .iter()
                .any(|call| call.contains("end-generation")),
            "{flag}: nothing is ended through an unproven tunnel"
        );
    }

    let (files, state, _settings, node, record, _document) = super::super::reboot_tests::fixture();
    std::fs::write(files.path().join("survivor"), "").expect("flag");
    let node = node.test_ssh(fake_ssh(files.path()));
    let guest = reach(&node, &state, "one", &record).await.expect("reach");
    let error = end_previous_generation(&node, &guest)
        .await
        .expect_err("a survivor fails adoption");
    assert!(
        format!("{error:#}").contains("processes survived: 42"),
        "{error:#}"
    );
}

/// Canary on Foundry, 1 December 2026: with the tunnel killed after adoption,
/// verify's exec proof outlasted the supervisor's 20 s revalidation bound, the
/// missed bound was deferred as contention, and the guest stayed Ready but
/// unreachable for 286 s. A proof that cannot run a command now ends well
/// inside that bound as a verified failure, never a missed deadline.
#[tokio::test]
async fn a_hung_exec_proof_fails_verify_quickly_and_never_as_contention() {
    let (files, state, _settings, node, record, _document) = super::super::reboot_tests::fixture();
    let node = node.test_ssh(fake_ssh(files.path()));
    reach(&node, &state, "one", &record).await.expect("adopted");
    std::fs::write(files.path().join("exec-hang"), "").expect("flag");
    let started = std::time::Instant::now();
    let error = prove_reachable(&node, &record)
        .await
        .expect_err("a guest no command reaches fails verify");
    // Tests scale the 10 s verify budget to 1 s.
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(
        !crate::guest::is_deadline(&error),
        "a failed proof is a verified failure, not contention: {error:#}"
    );
    assert!(
        !crate::supervisor::revalidation_deferrable(&error, Duration::ZERO),
        "{error:#}"
    );
    assert!(format!("{error:#}").contains("no command ran in the guest through its host tunnel"));
}

#[test]
fn the_verify_exec_proof_ends_well_inside_the_revalidation_bound() {
    let bound = transport::VERIFY_EXEC_PROOF.bound();
    assert!(
        bound.saturating_add(Duration::from_secs(5)) <= crate::supervisor::REVALIDATION_DEADLINE,
        "verify's exec proof ({bound:?}) must leave room for the rest of verify within {:?}",
        crate::supervisor::REVALIDATION_DEADLINE
    );
}
