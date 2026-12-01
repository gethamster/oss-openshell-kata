//! Deterministic, bounded workspace archives for a quiescent runtime move.
use super::Workspace;
use anyhow::{Context, Result, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions, Permissions, PermissionsExt};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io::{Read, Write},
    path::{Component, Path},
};

const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_WIRE: u64 = MAX_BYTES + 128 * 1024 * 1024;
/// Linux `PATH_MAX`. A path or link target past the USTAR fields travels in a GNU
/// long-name or long-link record; a checkout's `node_modules` goes well past 255.
const MAX_PATH_BYTES: usize = 4096;

/// Folders under `/sandbox` that a tool recreates on demand (decision
/// docker-move-copy-leaves-out-rebuildable-caches): package and tool caches.
const REBUILDABLE_PATHS: [&str; 5] = [
    ".cache",
    ".cargo/registry",
    ".cargo/git",
    ".npm/_cacache",
    ".bun/install/cache",
];

/// Whether a directory is rebuildable output a move leaves out: a fixed cache path, a
/// `target` folder beside a `Cargo.toml`, or a `node_modules` beside a `package.json`.
/// Only real directories qualify; a link of the same name still moves as link text.
fn rebuildable(full: &str, name: &OsStr, siblings: &[OsString]) -> bool {
    let beside = |manifest: &str| siblings.iter().any(|sibling| sibling == manifest);
    REBUILDABLE_PATHS.contains(&full)
        || (name == "target" && beside("Cargo.toml"))
        || (name == "node_modules" && beside("package.json"))
}

/// The agent harness's own state under `/sandbox/.adam` that a move leaves out
/// (Foundry, 1 Dec 2026: a 6.5 GB `adam.db` passed the byte limit and 126,683 files
/// under `.adam/sandbox` passed the entry limit, so a workspace image update parked):
/// - `adam.db` and its SQLite side files: the harness session store. Studio keeps
///   every conversation's history and continues a later message in a new harness
///   session seeded from it, and a replacement sandbox already starts without it.
/// - `sandbox`: each conversation's scratch directory, removed after a week idle.
/// - `cache`: harness caches it recreates on demand.
///
/// Agent definitions (`compile`, `discovery`) still move; the owner manages them.
const HARNESS_DIRECTORIES: [&str; 2] = [".adam/sandbox", ".adam/cache"];
const HARNESS_FILES: [&str; 4] = [
    ".adam/adam.db",
    ".adam/adam.db-wal",
    ".adam/adam.db-shm",
    ".adam/adam.db-journal",
];

/// Whether an entry is harness state a move leaves out (see [`HARNESS_DIRECTORIES`]).
/// Only real directories and regular files qualify; a link of the same name still
/// moves as link text.
fn harness_state(full: &str, metadata: &cap_std::fs::Metadata) -> bool {
    (metadata.is_dir() && HARNESS_DIRECTORIES.contains(&full))
        || (metadata.is_file() && HARNESS_FILES.contains(&full))
}

fn reserved(name: &str) -> bool {
    name == ".system-processes" || name == ".system-quiesced" || name.starts_with(".system-import-")
}

/// The file system's own recovery directory at the root of a volume. A fresh ext4
/// volume has one owned by root (Foundry, 1 Dec 2026: `drwxrws--- root:10001` on every
/// new hosted workspace volume), which the helper, running as the workspace user with no
/// capabilities, may not change. It is not workspace data: export leaves it out, import
/// leaves the target's in place and ignores one an archive carries.
const LOST_AND_FOUND: &str = "lost+found";

/// Whether a top-level name belongs to the volume or the helper, not the workspace.
fn kept_in_place(name: &OsStr) -> bool {
    name == LOST_AND_FOUND || name.to_str().is_some_and(reserved)
}

fn path(value: &Path) -> Result<String> {
    let value = value
        .to_str()
        .context("workspace archive path must be UTF-8")?;
    ensure!(
        !value.is_empty() && value.len() <= MAX_PATH_BYTES,
        "workspace archive path limit exceeded"
    );
    ensure!(
        Path::new(value)
            .components()
            .all(|part| matches!(part, Component::Normal(_))),
        "invalid workspace archive path"
    );
    ensure!(
        !reserved(value.split('/').next().context("archive path")?),
        "reserved workspace path"
    );
    Ok(value.into())
}

/// A symlink the archive may carry. Its target is link text only: neither export nor
/// import ever follows a link (every open and directory walk is no-follow), so the
/// target names what the workspace user sees, not what the helper touches.
///
/// - A relative target must stay inside `/sandbox`.
/// - An absolute target must be normalized (no `.` or `..`). Tools write these into a
///   workspace for paths of the image both runtimes share: a toolchain linked into
///   `.rustup`, a Python virtual environment's interpreter, a coding CLI's launcher
///   links. The workspace user can create the same link in either runtime.
fn link_target(name: &str, target: &Path) -> Result<()> {
    ensure!(
        !target.as_os_str().is_empty() && target.as_os_str().len() <= 4096,
        "invalid workspace symlink target"
    );
    if target.is_absolute() {
        ensure!(
            target
                .components()
                .skip(1)
                .all(|part| matches!(part, Component::Normal(_))),
            "absolute workspace symlink must be normalized"
        );
        return Ok(());
    }
    let mut depth = Path::new(name)
        .parent()
        .map_or(0, |parent| parent.components().count());
    for part in target.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => anyhow::bail!("workspace symlink escapes its root"),
        }
    }
    Ok(())
}

/// The kind of a runtime-only file a move leaves out (decision
/// docker-move-copy-skips-sockets-and-pipes): it exists only while a process holds it
/// open, so it cannot be carried to another sandbox.
fn special_kind(file_type: cap_std::fs::FileType) -> Option<&'static str> {
    use cap_std::fs::FileTypeExt;
    if file_type.is_socket() {
        Some("socket")
    } else if file_type.is_fifo() {
        Some("fifo")
    } else if file_type.is_char_device() {
        Some("character device")
    } else if file_type.is_block_device() {
        Some("block device")
    } else {
        None
    }
}

/// Export files, directories and confined relative symlinks in canonical order,
/// leaving out rebuildable build output (see [`rebuildable`]), the agent harness's own
/// state (see [`harness_state`]) and runtime-only special files (see [`special_kind`]).
/// Harness state and special files are each named on their own line in `log`. The
/// byte and entry limits apply to what is left.
pub fn export(workspace: &Workspace, output: impl Write, mut log: impl Write) -> Result<()> {
    super::process::verify_frozen_export(workspace)?;
    let mut state = Export {
        archive: tar::Builder::new(output),
        log: &mut log,
        entries: 0,
        bytes: 0,
    };
    export_dir(&workspace.directory, Path::new(""), &mut state)?;
    state.archive.finish()?;
    Ok(())
}

struct Export<'a, W: Write> {
    archive: tar::Builder<W>,
    log: &'a mut dyn Write,
    entries: usize,
    bytes: u64,
}

fn export_dir<W: Write>(directory: &Dir, prefix: &Path, state: &mut Export<'_, W>) -> Result<()> {
    let mut names = directory
        .entries()?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    for name in &names {
        if prefix.as_os_str().is_empty() && kept_in_place(name) {
            continue;
        }
        let full = prefix.join(name);
        let full = path(&full)?;
        let metadata = directory
            .symlink_metadata(name)
            .with_context(|| format!("inspect /sandbox/{full}"))?;
        if metadata.is_dir() && rebuildable(&full, name, &names) {
            continue;
        }
        if harness_state(&full, &metadata) {
            writeln!(
                state.log,
                "kata-workspace: left out harness state /sandbox/{full}: the agent rebuilds it"
            )?;
            continue;
        }
        if let Some(kind) = special_kind(metadata.file_type()) {
            writeln!(
                state.log,
                "kata-workspace: skipped {kind} /sandbox/{full}: it exists only at runtime and cannot move"
            )?;
            continue;
        }
        state.entries += 1;
        ensure!(
            state.entries <= MAX_ENTRIES,
            "workspace archive entry limit exceeded"
        );
        let mut header = tar::Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_mode(metadata.permissions().mode() & 0o777);
        if metadata.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            state
                .archive
                .append_data(&mut header, &full, std::io::empty())?;
            let child = directory
                .open_dir_nofollow(name)
                .with_context(|| format!("open /sandbox/{full}"))?;
            export_dir(&child, Path::new(&full), state)?;
        } else if metadata.file_type().is_symlink() {
            // `read_link_contents`: `read_link` refuses an absolute target outright.
            let target = directory
                .read_link_contents(name)
                .with_context(|| format!("read link /sandbox/{full}"))?;
            link_target(&full, &target)?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            // `append_link` writes a GNU long-link record for a target that does not
            // fit the USTAR field, as `append_data` does for a long path.
            state.archive.append_link(&mut header, &full, &target)?;
        } else {
            ensure!(
                metadata.is_file(),
                "workspace contains an unknown file type"
            );
            state.bytes = state
                .bytes
                .checked_add(metadata.len())
                .context("workspace archive size overflow")?;
            ensure!(
                state.bytes <= MAX_BYTES,
                "workspace archive byte limit exceeded"
            );
            let mut options = OpenOptions::new();
            options.read(true).follow(FollowSymlinks::No);
            let file = directory
                .open_with(name, &options)
                .with_context(|| format!("open /sandbox/{full}"))?;
            let actual = file.metadata()?;
            ensure!(
                actual.is_file() && actual.len() == metadata.len(),
                "workspace file changed during export"
            );
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(actual.len());
            state.archive.append_data(&mut header, &full, file)?;
        }
    }
    Ok(())
}

/// Validate an entire archive in a private staging tree before replacing data.
/// Replaying the same archive is idempotent; helper process state and the volume's
/// `lost+found` are preserved. A top-level entry the helper does not own and cannot
/// remove stays in place and is named in `log`; one the archive also carries fails the
/// import, since it cannot be replaced.
pub fn import(workspace: &Workspace, input: impl Read, mut log: impl Write) -> Result<()> {
    let name = format!(".system-import-{}", uuid::Uuid::new_v4());
    super::files::create_private_directory(&workspace.directory, &name)?;
    let staging = Workspace {
        directory: workspace.directory.open_dir_nofollow(&name)?,
        root: workspace.root.join(&name),
    };
    let result = import_staged(&staging, input).and_then(|directories| {
        let names = workspace
            .directory
            .entries()?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        for existing in names {
            if kept_in_place(&existing) {
                continue;
            }
            replace_existing(&workspace.directory, &existing, &mut log)?;
        }
        for entry in staging.directory.entries()? {
            let name = entry?.file_name();
            staging
                .directory
                .rename(&name, &workspace.directory, &name)
                .with_context(|| format!("move in /sandbox/{}", name.to_string_lossy()))?;
        }
        restore_directory_modes(workspace, directories)?;
        super::files::sync_directory(&workspace.directory)
    });
    remove_tree(&workspace.directory, OsStr::new(&name), Path::new(&name))?;
    result
}

/// Remove one top-level entry of the target before the staged archive moves in. An
/// entry another user owns (a root-owned directory on a fresh volume) is left in place
/// with a warning when it cannot be removed; any other failure fails the import.
fn replace_existing(parent: &Dir, name: &OsStr, log: &mut impl Write) -> Result<()> {
    use cap_std::fs::MetadataExt;
    let display = Path::new(name);
    let owner = parent
        .symlink_metadata(name)
        .with_context(|| format!("inspect /sandbox/{}", display.display()))?
        .uid();
    let helper = rustix::process::geteuid();
    match remove_tree(parent, name, display) {
        Ok(()) => Ok(()),
        Err(error) if !helper.is_root() && owner != helper.as_raw() => {
            writeln!(
                log,
                "kata-workspace: left /sandbox/{} in place: it belongs to uid {owner}, not this helper, and cannot be removed: {error:#}",
                display.display()
            )?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Remove a tree without following links. A directory the helper owns is first made
/// traversable (the archive may have restored a read-only mode); a directory another
/// user owns is never chmodded, since the workspace user may not change it. `display`
/// is the path under `/sandbox` each failure names.
fn remove_tree(parent: &Dir, name: &OsStr, display: &Path) -> Result<()> {
    use cap_std::fs::MetadataExt;
    let named = || format!("remove /sandbox/{}", display.display());
    let metadata = parent.symlink_metadata(name).with_context(named)?;
    if metadata.is_dir() {
        let directory = parent.open_dir_nofollow(name).with_context(named)?;
        let helper = rustix::process::geteuid();
        if helper.is_root() || metadata.uid() == helper.as_raw() {
            let mode = metadata.permissions().mode();
            directory
                .set_permissions(".", Permissions::from_mode(mode | 0o700))
                .with_context(|| format!("make /sandbox/{} writable", display.display()))?;
        }
        for entry in directory.entries().with_context(named)? {
            let child = entry.with_context(named)?.file_name();
            remove_tree(&directory, &child, &display.join(&child))?;
        }
        parent.remove_dir(name).with_context(named)?;
    } else {
        parent.remove_file(name).with_context(named)?;
    }
    Ok(())
}

fn import_staged(workspace: &Workspace, input: impl Read) -> Result<Vec<(String, u32)>> {
    let mut archive = tar::Archive::new(input.take(MAX_WIRE + 1));
    let mut names = BTreeSet::new();
    let mut directories = Vec::new();
    let mut bytes = 0_u64;
    // Export writes USTAR entries, each preceded by a GNU long-name or long-link
    // record when its path or link target does not fit the USTAR fields. Those
    // records are folded into the entry they precede; every entry itself is USTAR,
    // and its full path and target are checked below like any other.
    for entry in archive.entries()? {
        let mut entry = entry?;
        ensure!(
            entry.header().as_ustar().is_some(),
            "workspace archive must use USTAR headers"
        );
        let name = path(&entry.path()?)?;
        ensure!(
            names.insert(name.clone()) && names.len() <= MAX_ENTRIES,
            "duplicate or excessive workspace entries"
        );
        let kind = entry.header().entry_type();
        let mode = entry.header().mode()? & 0o777;
        let size = entry.header().size()?;
        bytes = bytes
            .checked_add(size)
            .context("workspace archive size overflow")?;
        ensure!(bytes <= MAX_BYTES, "workspace archive byte limit exceeded");
        // An archive from an older export may carry its source volume's lost+found;
        // the target keeps its own (see `LOST_AND_FOUND`).
        if name.split('/').next() == Some(LOST_AND_FOUND) {
            continue;
        }
        let entry_error = || format!("write /sandbox/{name}");
        let (parent, leaf) = workspace
            .parent(&format!("/sandbox/{name}"), true)
            .with_context(entry_error)?;
        if kind.is_dir() {
            ensure!(size == 0, "invalid directory entry");
            super::files::create_private_directory(&parent, &leaf).with_context(entry_error)?;
            directories.push((name, mode));
        } else if kind.is_file() {
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                .follow(FollowSymlinks::No);
            let mut file = parent
                .open_with(&leaf, &options)
                .with_context(entry_error)?;
            ensure!(
                std::io::copy(&mut entry, &mut file)? == size,
                "truncated workspace file"
            );
            file.set_permissions(Permissions::from_mode(mode))?;
            file.sync_all()?;
        } else if kind.is_symlink() {
            ensure!(size == 0, "invalid symlink entry");
            let target = entry
                .link_name()?
                .context("missing workspace symlink target")?;
            link_target(&name, &target)?;
            // Creates the link without resolving its target (`symlink` refuses an
            // absolute one); the leaf is created in a no-follow parent.
            parent
                .symlink_contents(&target, &leaf)
                .with_context(entry_error)?;
        } else {
            anyhow::bail!("unsupported workspace archive entry");
        }
    }
    let mut remaining = archive.into_inner();
    let mut padding = [0; 65536];
    loop {
        let read = remaining.read(&mut padding)?;
        if read == 0 {
            break;
        }
        ensure!(
            padding[..read].iter().all(|byte| *byte == 0),
            "trailing workspace archive data"
        );
    }
    ensure!(
        remaining.limit() > 0,
        "workspace archive wire limit exceeded"
    );
    Ok(directories)
}

fn restore_directory_modes(
    workspace: &Workspace,
    mut directories: Vec<(String, u32)>,
) -> Result<()> {
    directories.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    for (name, mode) in directories {
        let restore = || format!("restore the mode of /sandbox/{name}");
        let (parent, leaf) = workspace
            .parent(&format!("/sandbox/{name}"), false)
            .with_context(restore)?;
        parent
            .open_dir_nofollow(leaf)
            .with_context(restore)?
            .set_permissions(".", Permissions::from_mode(mode))
            .with_context(restore)?;
    }
    Ok(())
}
