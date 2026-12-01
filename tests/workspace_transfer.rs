//! Workspace migration preserves data while rejecting archive escapes.
use openshell_kata::workspace::{self, Workspace};
use std::{
    fs,
    io::Cursor,
    os::unix::fs::{PermissionsExt, symlink},
};

#[test]
fn deterministic_archives_round_trip_files_modes_links_and_ignore_control_state() {
    let source = tempfile::tempdir().expect("source");
    fs::create_dir_all(source.path().join(".git/objects")).expect("git");
    fs::create_dir(source.path().join(".system-processes")).expect("processes");
    fs::write(source.path().join(".system-processes/private"), b"control").expect("control");
    fs::write(
        source.path().join(".git/config"),
        b"uncommitted\0configuration",
    )
    .expect("config");
    fs::write(source.path().join("run"), b"#!/bin/sh\nexit 0\n").expect("script");
    fs::set_permissions(source.path().join("run"), fs::Permissions::from_mode(0o751))
        .expect("mode");
    symlink("../run", source.path().join(".git/run")).expect("relative link");
    fs::set_permissions(
        source.path().join(".git"),
        fs::Permissions::from_mode(0o555),
    )
    .expect("read-only directory mode");
    let source_path = source.path().to_path_buf();
    let source = Workspace::open(source.path()).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink()).expect("export");
    let mut repeated = Vec::new();
    workspace::export(&source, &mut repeated, std::io::sink()).expect("repeat export");
    assert_eq!(archive, repeated);
    let target = tempfile::tempdir().expect("target");
    fs::write(target.path().join("stale"), b"old").expect("stale target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink()).expect("import");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink())
        .expect("idempotent replay");
    let mut actual = Vec::new();
    workspace::export(&target_workspace, &mut actual, std::io::sink()).expect("re-export");
    assert_eq!(archive, actual);
    fs::set_permissions(source_path.join(".git"), fs::Permissions::from_mode(0o755))
        .expect("restore source cleanup permissions");
    fs::set_permissions(
        target.path().join(".git"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("restore target cleanup permissions");
    assert!(!target.path().join("stale").exists());
    assert!(!target.path().join(".system-processes").exists());
    assert_eq!(
        fs::read_link(target.path().join(".git/run")).expect("link"),
        std::path::Path::new("../run")
    );
    assert_eq!(
        fs::metadata(target.path().join("run"))
            .expect("mode")
            .permissions()
            .mode()
            & 0o777,
        0o751
    );
}

#[test]
fn invalid_archive_leaves_destination_intact_and_removes_staging() {
    let target = tempfile::tempdir().expect("target");
    fs::write(target.path().join("keep"), b"original").expect("original");
    let workspace = Workspace::open(target.path()).expect("workspace");
    for link in ["/etc/../passwd", "../outside", "a/../../outside"] {
        let mut bytes = Vec::new();
        let mut archive = tar::Builder::new(&mut bytes);
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_link_name(link).expect("link target");
        archive
            .append_data(&mut header, "escape", std::io::empty())
            .expect("archive");
        archive.finish().expect("finish");
        drop(archive);
        assert!(workspace::import(&workspace, Cursor::new(bytes), std::io::sink()).is_err());
        assert_eq!(
            fs::read(target.path().join("keep")).expect("kept"),
            b"original"
        );
        assert_eq!(fs::read_dir(target.path()).expect("entries").count(), 1);
    }
}

#[test]
fn escaping_relative_link_is_rejected() {
    let source = tempfile::tempdir().expect("source");
    let outside = tempfile::tempdir().expect("outside");
    let escape = std::path::Path::new("..").join(outside.path().file_name().expect("name"));
    symlink(&escape, source.path().join("escape")).expect("escaping relative link");
    let workspace = Workspace::open(source.path()).expect("workspace");
    assert!(workspace::export(&workspace, Vec::new(), std::io::sink()).is_err());
}

/// Foundry, 1 Dec 2026: a thread's move to Docker was refused three times with
/// "workspace contains a special file" for a socket or FIFO a coding tool left under
/// `/sandbox`. Runtime-only files are left out and named in the log; nothing else changes.
#[test]
fn sockets_and_fifos_are_skipped_and_logged() {
    let source = tempfile::tempdir().expect("source");
    let root = source.path();
    fs::create_dir_all(root.join(".git/fsmonitor")).expect("git dir");
    fs::write(root.join("main.rs"), b"fn main() {}").expect("file");
    fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main").expect("head");
    symlink("../main.rs", root.join(".git/main")).expect("link");
    let _socket =
        std::os::unix::net::UnixListener::bind(root.join(".git/fsmonitor/ipc")).expect("socket");
    let status = std::process::Command::new("mkfifo")
        .arg(root.join("pipe"))
        .status()
        .expect("mkfifo");
    assert!(status.success());
    let source = Workspace::open(root).expect("source capability");
    let mut archive = Vec::new();
    let mut log = Vec::new();
    workspace::export(&source, &mut archive, &mut log).expect("export");
    let log = String::from_utf8(log).expect("log");
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        [
            "kata-workspace: skipped socket /sandbox/.git/fsmonitor/ipc: it exists only at runtime and cannot move",
            "kata-workspace: skipped fifo /sandbox/pipe: it exists only at runtime and cannot move",
        ]
    );
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink()).expect("import");
    let moved = target.path();
    assert!(!moved.join("pipe").exists());
    assert!(!moved.join(".git/fsmonitor/ipc").exists());
    assert!(moved.join(".git/fsmonitor").is_dir());
    assert_eq!(
        fs::read(moved.join("main.rs")).expect("file"),
        b"fn main() {}"
    );
    assert_eq!(
        fs::read(moved.join(".git/HEAD")).expect("head"),
        b"ref: refs/heads/main"
    );
    assert_eq!(
        fs::read_link(moved.join(".git/main")).expect("link"),
        std::path::Path::new("../main.rs")
    );
    let mut again = Vec::new();
    let mut quiet = Vec::new();
    workspace::export(&target_workspace, &mut again, &mut quiet).expect("re-export");
    assert_eq!(archive, again);
    assert!(quiet.is_empty());
}

/// Foundry, 27 Nov 2026: the Docker promotion preflight failed with "a path led outside
/// of the filesystem" on links a thread sandbox writes for image paths.
#[test]
fn absolute_links_to_image_paths_move_as_link_text() {
    let source = tempfile::tempdir().expect("source");
    let links = [
        (
            ".rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu",
            "/usr/local/toolchains/rust/rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu",
        ),
        (
            ".coding/codex-home/tmp/arg0-linux/codex-arg0R62Pxd/apply_patch",
            "/usr/local/bin/codex",
        ),
        ("repo/.venv/bin/python", "/usr/bin/python3"),
        ("repo/current", "/sandbox/repo/releases/1"),
    ];
    for (name, target) in links {
        let path = source.path().join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("parent");
        symlink(target, &path).expect("absolute link");
    }
    let source = Workspace::open(source.path()).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink())
        .expect("export carries absolute links");
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink()).expect("import");
    for (name, link) in links {
        assert_eq!(
            fs::read_link(target.path().join(name)).expect("link"),
            std::path::Path::new(link)
        );
    }
    let mut again = Vec::new();
    workspace::export(&target_workspace, &mut again, std::io::sink()).expect("re-export");
    assert_eq!(archive, again);
}

/// An absolute link is never followed: export carries no bytes from its target, and
/// import refuses an entry beneath it instead of writing through it.
#[test]
fn absolute_links_are_never_followed() {
    let outside = tempfile::tempdir().expect("outside");
    fs::write(outside.path().join("secret"), b"outside data").expect("secret");
    let source = tempfile::tempdir().expect("source");
    symlink(outside.path(), source.path().join("out")).expect("absolute directory link");
    symlink(outside.path().join("secret"), source.path().join("secret")).expect("file link");
    let source = Workspace::open(source.path()).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink()).expect("export");
    assert!(!archive.windows(12).any(|window| window == b"outside data"));

    let mut bytes = Vec::new();
    let mut builder = tar::Builder::new(&mut bytes);
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    header.set_mode(0o777);
    header
        .set_link_name(outside.path())
        .expect("absolute link target");
    builder
        .append_data(&mut header, "out", std::io::empty())
        .expect("link entry");
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(4);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, "out/planted", &b"evil"[..])
        .expect("file beneath link");
    builder.finish().expect("finish");
    drop(builder);
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    assert!(workspace::import(&target_workspace, Cursor::new(bytes), std::io::sink()).is_err());
    assert!(!outside.path().join("planted").exists());
    assert_eq!(fs::read_dir(target.path()).expect("entries").count(), 0);
}

/// Foundry, 27 Nov 2026: the first Docker move that got past sandbox creation failed
/// with "workspace archive must use USTAR headers". A checkout's longer paths (and
/// link targets) do not fit a USTAR header, so export writes GNU long-name records.
#[test]
fn long_paths_and_link_targets_move_intact() {
    let source = tempfile::tempdir().expect("source");
    let deep = format!(
        "repo/node_modules/{}/dist/{}",
        "a-package-with-a-long-name/node_modules/another-package-with-a-long-name".repeat(2),
        "x".repeat(120)
    );
    assert!(deep.len() > 255, "longer than a USTAR name and prefix");
    let file = source.path().join(&deep);
    fs::create_dir_all(file.parent().expect("parent")).expect("parent");
    fs::write(&file, b"contents").expect("long file");
    let target = format!("/usr/local/toolchains/{}", "t".repeat(140));
    symlink(&target, source.path().join("long-link")).expect("long link");
    let source = Workspace::open(source.path()).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink()).expect("export long paths");
    let destination = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(destination.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink())
        .expect("import long paths");
    assert_eq!(
        fs::read(destination.path().join(&deep)).expect("long file"),
        b"contents"
    );
    assert_eq!(
        fs::read_link(destination.path().join("long-link")).expect("long link"),
        std::path::Path::new(&target)
    );
    let mut again = Vec::new();
    workspace::export(&target_workspace, &mut again, std::io::sink()).expect("re-export");
    assert_eq!(archive, again);
}

#[test]
fn rebuildable_build_output_is_left_out_of_the_move() {
    let source = tempfile::tempdir().expect("source");
    let root = source.path();
    for dir in [
        ".cache/pip",
        ".cargo/registry/index",
        ".cargo/bin",
        ".npm/_cacache",
        "app/target/debug",
        "app/node_modules/left-pad",
        "web/node_modules/kept",
        "notes/target",
    ] {
        fs::create_dir_all(root.join(dir)).expect("dir");
    }
    fs::write(root.join("app/Cargo.toml"), b"[package]").expect("cargo manifest");
    fs::write(root.join("app/package.json"), b"{}").expect("npm manifest");
    fs::write(root.join("app/target/debug/big"), b"bin").expect("build output");
    fs::write(root.join(".cargo/bin/tool"), b"bin").expect("installed tool");
    fs::write(root.join("notes/target/plan"), b"keep").expect("plain target");
    fs::create_dir(root.join("linked")).expect("linked parent");
    fs::write(root.join("linked/Cargo.toml"), b"[package]").expect("linked manifest");
    symlink("../app", root.join("linked/target")).expect("target link");
    let source = Workspace::open(root).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink()).expect("export");
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink()).expect("import");
    let moved = target.path();
    for gone in [
        ".cache",
        ".cargo/registry",
        ".npm/_cacache",
        "app/target",
        "app/node_modules",
    ] {
        assert!(!moved.join(gone).exists(), "{gone} should be left out");
    }
    assert!(moved.join(".npm").is_dir());
    assert!(moved.join(".cargo/bin/tool").is_file());
    assert!(moved.join("app/Cargo.toml").is_file());
    assert!(moved.join("web/node_modules/kept").is_dir());
    assert!(moved.join("notes/target/plan").is_file());
    assert_eq!(
        fs::read_link(moved.join("linked/target")).expect("link"),
        std::path::Path::new("../app")
    );
}

/// Foundry, 1 Dec 2026: a team workspace image update failed on the byte limit
/// (`.adam/adam.db`, 6.5 GB) and then the entry limit (126,683 files under
/// `.adam/sandbox`). Harness state stays behind, past both limits; definitions move.
#[test]
fn harness_session_store_and_scratch_are_left_out_of_the_move() {
    let source = tempfile::tempdir().expect("source");
    let root = source.path();
    for dir in [".adam/sandbox/sessions/a", ".adam/cache/x", ".adam/compile"] {
        fs::create_dir_all(root.join(dir)).expect("dir");
    }
    // Past the entry limit on its own.
    for n in 0..100_001 {
        fs::write(root.join(format!(".adam/sandbox/sessions/a/{n}")), b"").expect("scratch");
    }
    // Past the byte limit on its own, without writing a gigabyte.
    let db = fs::File::create(root.join(".adam/adam.db")).expect("db");
    db.set_len(1024 * 1024 * 1024 + 1).expect("sparse db");
    for side in ["adam.db-wal", "adam.db-shm", "adam.db-journal"] {
        fs::write(root.join(".adam").join(side), b"x").expect("side file");
    }
    fs::write(root.join(".adam/compile/manifest.json"), b"{}").expect("definitions");
    fs::write(root.join(".adam/adam.db.notes"), b"keep").expect("similar name");
    fs::create_dir_all(root.join("app/.adam/sandbox")).expect("nested");
    let source = Workspace::open(root).expect("source capability");
    let mut archive = Vec::new();
    let mut log = Vec::new();
    workspace::export(&source, &mut archive, &mut log).expect("export");
    let log = String::from_utf8(log).expect("log");
    for gone in [
        ".adam/adam.db",
        ".adam/adam.db-wal",
        ".adam/sandbox",
        ".adam/cache",
    ] {
        assert!(
            log.contains(&format!("left out harness state /sandbox/{gone}:")),
            "{log}"
        );
    }
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink()).expect("import");
    let moved = target.path();
    for gone in [
        ".adam/adam.db",
        ".adam/adam.db-wal",
        ".adam/adam.db-shm",
        ".adam/adam.db-journal",
        ".adam/sandbox",
        ".adam/cache",
    ] {
        assert!(!moved.join(gone).exists(), "{gone} should be left out");
    }
    assert!(moved.join(".adam/compile/manifest.json").is_file());
    assert!(moved.join(".adam/adam.db.notes").is_file());
    assert!(moved.join("app/.adam/sandbox").is_dir());
}

#[test]
fn harness_names_that_are_links_still_move_as_link_text() {
    let source = tempfile::tempdir().expect("source");
    let root = source.path();
    fs::create_dir_all(root.join(".adam")).expect("dir");
    symlink("../notes", root.join(".adam/sandbox")).expect("link");
    symlink("../notes.db", root.join(".adam/adam.db")).expect("link");
    let source = Workspace::open(root).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink()).expect("export");
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive), std::io::sink()).expect("import");
    assert_eq!(
        fs::read_link(target.path().join(".adam/sandbox")).expect("link"),
        std::path::Path::new("../notes")
    );
    assert_eq!(
        fs::read_link(target.path().join(".adam/adam.db")).expect("link"),
        std::path::Path::new("../notes.db")
    );
}

/// Foundry, 1 Dec 2026: every copy into a new hosted workspace volume failed with
/// "Operation not permitted": a fresh ext4 volume has a root-owned `lost+found`, and
/// import chmodded it before removing it. Export leaves it out, import leaves the
/// target's in place untouched and ignores one an archive carries.
#[test]
fn lost_and_found_is_never_exported_or_replaced() {
    let source = tempfile::tempdir().expect("source");
    fs::create_dir(source.path().join("lost+found")).expect("source lost+found");
    fs::write(source.path().join("lost+found/#12"), b"recovered").expect("recovered");
    fs::write(source.path().join("main.rs"), b"fn main() {}").expect("file");
    let source = Workspace::open(source.path()).expect("source capability");
    let mut archive = Vec::new();
    workspace::export(&source, &mut archive, std::io::sink()).expect("export");
    let names = tar::Archive::new(Cursor::new(&archive))
        .entries()
        .expect("entries")
        .map(|entry| entry.expect("entry").path().expect("path").into_owned())
        .collect::<Vec<_>>();
    assert_eq!(names, [std::path::Path::new("main.rs")]);

    // An archive from an older export may still carry one.
    let mut carried = Vec::new();
    let mut builder = tar::Builder::new(&mut carried);
    for (name, kind, body) in [
        ("lost+found", tar::EntryType::Directory, &b""[..]),
        ("lost+found/#12", tar::EntryType::Regular, &b"old"[..]),
        ("main.rs", tar::EntryType::Regular, &b"fn main() {}"[..]),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(kind);
        header.set_size(body.len() as u64);
        header.set_mode(0o755);
        builder.append_data(&mut header, name, body).expect("entry");
    }
    builder.finish().expect("finish");
    drop(builder);

    let target = tempfile::tempdir().expect("target");
    let lost = target.path().join("lost+found");
    fs::create_dir(&lost).expect("target lost+found");
    fs::write(lost.join("#7"), b"fsck").expect("fsck file");
    // A mode the helper could not change on a volume it does not own: any chmod shows.
    fs::set_permissions(&lost, fs::Permissions::from_mode(0o2070)).expect("mode");
    fs::write(target.path().join("stale"), b"old").expect("stale");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    for archive in [&archive, &carried] {
        workspace::import(&target_workspace, Cursor::new(archive), std::io::sink())
            .expect("import beside lost+found");
        assert_eq!(
            fs::symlink_metadata(&lost)
                .expect("kept")
                .permissions()
                .mode()
                & 0o7777,
            0o2070
        );
    }
    fs::set_permissions(&lost, fs::Permissions::from_mode(0o755)).expect("cleanup mode");
    assert_eq!(fs::read(lost.join("#7")).expect("fsck file"), b"fsck");
    assert!(!lost.join("#12").exists());
    assert!(!target.path().join("stale").exists());
    assert_eq!(
        fs::read(target.path().join("main.rs")).expect("file"),
        b"fn main() {}"
    );
}

/// The live failure, as the guest runs it: the helper as uid 10001 against a volume
/// whose `lost+found` is `drwxrws--- root:10001`, plus another root-owned directory.
/// Needs root to set up the ownership (CI's container, or `docker run` locally);
/// skipped otherwise.
#[test]
fn non_root_helper_imports_beside_root_owned_entries() {
    use std::os::unix::{fs::chown, process::CommandExt};
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: needs root to create entries the helper does not own");
        return;
    }
    const USER: u32 = 10001;
    let base = tempfile::tempdir().expect("base");
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o755)).expect("base mode");
    let sandbox = base.path().join("sandbox");
    fs::create_dir(&sandbox).expect("sandbox");
    chown(&sandbox, Some(USER), Some(USER)).expect("sandbox owner");
    let lost = sandbox.join("lost+found");
    fs::create_dir(&lost).expect("lost+found");
    chown(&lost, Some(0), Some(USER)).expect("lost+found owner");
    fs::set_permissions(&lost, fs::Permissions::from_mode(0o2770)).expect("lost+found mode");
    let foreign = sandbox.join("foreign");
    fs::create_dir(&foreign).expect("foreign");
    fs::write(foreign.join("data"), b"root").expect("foreign data");
    fs::write(sandbox.join("stale"), b"old").expect("stale");
    chown(sandbox.join("stale"), Some(USER), Some(USER)).expect("stale owner");

    let import = |archive: &[u8]| {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_kata-workspace"))
            .arg("--root")
            .arg(&sandbox)
            .arg("import")
            .uid(USER)
            .gid(USER)
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("helper");
        std::io::Write::write_all(&mut child.stdin.take().expect("stdin"), archive)
            .expect("archive");
        let output = child.wait_with_output().expect("helper exit");
        (
            output.status.success(),
            String::from_utf8(output.stderr).expect("stderr"),
        )
    };
    let archive_of = |name: &str| {
        let source = tempfile::tempdir().expect("source");
        fs::create_dir(source.path().join(name)).expect("dir");
        fs::write(source.path().join(name).join("main.rs"), b"fn main() {}").expect("file");
        let mut archive = Vec::new();
        workspace::export(
            &Workspace::open(source.path()).expect("source capability"),
            &mut archive,
            std::io::sink(),
        )
        .expect("export");
        archive
    };

    let (ok, stderr) = import(&archive_of("app"));
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("left /sandbox/foreign in place: it belongs to uid 0"),
        "{stderr}"
    );
    assert!(!stderr.contains("lost+found"), "{stderr}");
    let kept = fs::symlink_metadata(&lost).expect("lost+found kept");
    assert_eq!(kept.permissions().mode() & 0o7777, 0o2770);
    assert_eq!(
        fs::read(foreign.join("data")).expect("foreign kept"),
        b"root"
    );
    assert!(!sandbox.join("stale").exists());
    assert!(sandbox.join("app/main.rs").is_file());

    // An archive entry the helper cannot put in place fails, naming its path.
    let (ok, stderr) = import(&archive_of("foreign"));
    assert!(!ok);
    assert!(stderr.contains("/sandbox/foreign"), "{stderr}");
    assert_eq!(
        fs::read(foreign.join("data")).expect("foreign kept"),
        b"root"
    );
}
