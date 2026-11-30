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
    workspace::export(&source, &mut archive).expect("export");
    let mut repeated = Vec::new();
    workspace::export(&source, &mut repeated).expect("repeat export");
    assert_eq!(archive, repeated);
    let target = tempfile::tempdir().expect("target");
    fs::write(target.path().join("stale"), b"old").expect("stale target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive)).expect("import");
    workspace::import(&target_workspace, Cursor::new(&archive)).expect("idempotent replay");
    let mut actual = Vec::new();
    workspace::export(&target_workspace, &mut actual).expect("re-export");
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
        assert!(workspace::import(&workspace, Cursor::new(bytes)).is_err());
        assert_eq!(
            fs::read(target.path().join("keep")).expect("kept"),
            b"original"
        );
        assert_eq!(fs::read_dir(target.path()).expect("entries").count(), 1);
    }
}

#[test]
fn symlink_parent_and_special_file_are_rejected() {
    let source = tempfile::tempdir().expect("source");
    let outside = tempfile::tempdir().expect("outside");
    let escape = std::path::Path::new("..").join(outside.path().file_name().expect("name"));
    symlink(&escape, source.path().join("escape")).expect("escaping relative link");
    let workspace = Workspace::open(source.path()).expect("workspace");
    assert!(workspace::export(&workspace, Vec::new()).is_err());
    fs::remove_file(source.path().join("escape")).expect("remove link");
    let _socket =
        std::os::unix::net::UnixListener::bind(source.path().join("socket")).expect("socket");
    assert!(workspace::export(&workspace, Vec::new()).is_err());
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
    workspace::export(&source, &mut archive).expect("export carries absolute links");
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive)).expect("import");
    for (name, link) in links {
        assert_eq!(
            fs::read_link(target.path().join(name)).expect("link"),
            std::path::Path::new(link)
        );
    }
    let mut again = Vec::new();
    workspace::export(&target_workspace, &mut again).expect("re-export");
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
    workspace::export(&source, &mut archive).expect("export");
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
    assert!(workspace::import(&target_workspace, Cursor::new(bytes)).is_err());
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
    workspace::export(&source, &mut archive).expect("export long paths");
    let destination = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(destination.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive)).expect("import long paths");
    assert_eq!(
        fs::read(destination.path().join(&deep)).expect("long file"),
        b"contents"
    );
    assert_eq!(
        fs::read_link(destination.path().join("long-link")).expect("long link"),
        std::path::Path::new(&target)
    );
    let mut again = Vec::new();
    workspace::export(&target_workspace, &mut again).expect("re-export");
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
    workspace::export(&source, &mut archive).expect("export");
    let target = tempfile::tempdir().expect("target");
    let target_workspace = Workspace::open(target.path()).expect("target capability");
    workspace::import(&target_workspace, Cursor::new(&archive)).expect("import");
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
