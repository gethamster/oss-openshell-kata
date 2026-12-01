//! Admission floor for the native thin pool's sparse backing file.
//!
//! The pool's data file may be sparse, so the pool can promise more than its
//! host filesystem still holds. Its metadata file is preallocated and dm-thin
//! never maps a block whose data write failed, so a host `ENOSPC` fails the
//! guest write with an I/O error, as `error_if_no_space` does, without
//! corrupting the pool. This floor keeps that the exception: while the data
//! file is sparse, a new guest is admitted only while the host keeps a fixed
//! reserve free. A guest's nominal disk is thin and is never required up front,
//! and a fully allocated data file already holds all of its space, so it skips
//! the floor.
use super::{Context, Node, NodeTransport, Result, Settings, args, bail};

/// Installed native node configuration that records the retained pool directory.
const NODE_CONFIG: &str = "/etc/openshell-kata/node.json";
/// Host space a sparse pool must keep free before admitting another guest.
const RESERVE_BYTES: u64 = 20 * 1024 * 1024 * 1024;

pub(super) async fn admit_host_storage(node: &Node, settings: &Settings) -> Result<()> {
    // Lima's disposable pool has no installed node configuration.
    if settings.node_transport != NodeTransport::LinuxLocal {
        return Ok(());
    }
    let config = node.node(&args(&["cat", NODE_CONFIG])).await?;
    let pool = pool_directory(&config.stdout)?;
    let data = format!("{pool}/data");
    let file = node
        .node(&args(&["stat", "--format=%s %b %B", "--", &data]))
        .await?;
    if fully_allocated(&file.stdout)? {
        return Ok(());
    }
    let output = node
        .node(&args(&[
            "stat",
            "--file-system",
            "--format=%a %S",
            "--",
            &pool,
        ]))
        .await?;
    let free = available_bytes(&output.stdout)?;
    if free < RESERVE_BYTES {
        tracing::warn!(
            free_bytes = free,
            floor_bytes = RESERVE_BYTES,
            "thin pool host filesystem is below its admission floor; refusing new guests"
        );
        bail!(
            "thin pool host filesystem has {free} bytes free, below the {RESERVE_BYTES}-byte \
             admission floor; refusing new guests"
        );
    }
    Ok(())
}

/// Whether `stat --format='%s %b %B'` shows every byte of the file allocated.
fn fully_allocated(stat: &[u8]) -> Result<bool> {
    let text = std::str::from_utf8(stat)?;
    let mut fields = text.split_whitespace();
    let (Some(size), Some(blocks), Some(unit), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        bail!("unexpected pool data file statistics");
    };
    let allocated = blocks
        .parse::<u64>()?
        .checked_mul(unit.parse::<u64>()?)
        .context("pool data allocation overflows")?;
    Ok(allocated >= size.parse::<u64>()?)
}

fn pool_directory(config: &[u8]) -> Result<String> {
    let config: serde_json::Value =
        serde_json::from_slice(config).context("invalid native node configuration")?;
    let pool = config
        .pointer("/pool/path")
        .and_then(serde_json::Value::as_str)
        .context("native node configuration has no pool directory")?;
    if !pool.starts_with('/') {
        bail!("native pool directory must be absolute");
    }
    Ok(pool.to_owned())
}

fn available_bytes(stat: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(stat)?;
    let mut fields = text.split_whitespace();
    let (Some(blocks), Some(size), None) = (fields.next(), fields.next(), fields.next()) else {
        bail!("unexpected host filesystem statistics");
    };
    blocks
        .parse::<u64>()?
        .checked_mul(size.parse::<u64>()?)
        .context("host free space overflows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{lifecycle::Settings, model::ResourceProfile};
    use std::os::unix::fs::PermissionsExt;

    fn settings(transport: NodeTransport) -> Settings {
        Settings {
            vm: "native".into(),
            node_transport: transport,
            resource_profile: ResourceProfile::FoundryBuild,
            state_dir: "/unused".into(),
            node_binary: "/opt/openshell-kata/kata-runtime".into(),
            image: None,
            max_sandboxes: Some(48),
        }
    }

    const GIB: u64 = 1024 * 1024 * 1024;
    const POOL_BYTES: u64 = 1280 * GIB;

    /// A node whose pool data file has `allocated` bytes of `POOL_BYTES` on
    /// disk and whose host filesystem has `free_bytes` free.
    fn fixture_node(
        files: &tempfile::TempDir,
        allocated: u64,
        free_bytes: u64,
    ) -> (Node, std::path::PathBuf) {
        let calls = files.path().join("calls");
        let runner = files.path().join("node.sh");
        std::fs::write(
            &runner,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{calls}'\ncase \"$1 $2\" in\n\
                 cat*) echo '{{\"pool\":{{\"path\":\"/var/lib/system/kata/pool\"}}}}' ;;\n\
                 'stat --file-system') echo '{free_blocks} 4096' ;;\n\
                 stat*) echo '{POOL_BYTES} {allocated_blocks} 512' ;;\nesac\n",
                calls = calls.display(),
                free_blocks = free_bytes / 4096,
                allocated_blocks = allocated / 512,
            ),
        )
        .expect("runner");
        std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let node = Node::with_transport("native", NodeTransport::LinuxLocal)
            .expect("node")
            .test_runner(runner);
        (node, calls)
    }

    #[tokio::test]
    async fn preallocated_pool_admits_guest_larger_than_host_free_space() {
        // Foundry: 234 GiB free, 256 GiB guest disk, fully preallocated pool.
        let files = tempfile::tempdir().expect("fixture directory");
        let (node, calls) = fixture_node(&files, POOL_BYTES, 234 * GIB);
        admit_host_storage(&node, &settings(NodeTransport::LinuxLocal))
            .await
            .expect("a preallocated pool already holds its space");
        assert_eq!(
            std::fs::read_to_string(&calls).expect("calls"),
            "cat /etc/openshell-kata/node.json\n\
             stat --format=%s %b %B -- /var/lib/system/kata/pool/data\n"
        );
    }

    #[tokio::test]
    async fn sparse_pool_keeps_a_fixed_reserve_not_a_whole_guest_disk() {
        let files = tempfile::tempdir().expect("fixture directory");
        let (node, _) = fixture_node(&files, 300 * GIB, 234 * GIB);
        admit_host_storage(&node, &settings(NodeTransport::LinuxLocal))
            .await
            .expect("234 GiB free is above the reserve");
        let (node, _) = fixture_node(&files, 300 * GIB, RESERVE_BYTES);
        admit_host_storage(&node, &settings(NodeTransport::LinuxLocal))
            .await
            .expect("exactly the reserve free is admitted");
        let (node, _) = fixture_node(&files, 300 * GIB, RESERVE_BYTES - 4096);
        let error = admit_host_storage(&node, &settings(NodeTransport::LinuxLocal))
            .await
            .expect_err("one block short of the reserve is refused");
        assert!(format!("{error:#}").contains("below the 21474836480-byte admission floor"));
    }

    #[tokio::test]
    async fn lima_disposable_pool_is_not_asked() {
        let files = tempfile::tempdir().expect("fixture directory");
        let (node, calls) = fixture_node(&files, 0, 0);
        admit_host_storage(&node, &settings(NodeTransport::Lima))
            .await
            .expect("Lima skips the floor");
        assert!(!calls.exists());
    }

    #[test]
    fn malformed_node_answers_fail_closed() {
        assert!(pool_directory(b"{}").is_err());
        assert!(pool_directory(br#"{"pool":{"path":"relative"}}"#).is_err());
        assert!(available_bytes(b"12").is_err());
        assert!(available_bytes(b"12 4096 extra").is_err());
        assert!(available_bytes(b"-1 4096").is_err());
        assert_eq!(available_bytes(b"3 4096\n").expect("bytes"), 12288);
        assert!(fully_allocated(b"1024 2").is_err());
        assert!(fully_allocated(b"1024 2 512\n").expect("full"));
        assert!(!fully_allocated(b"1024 1 512\n").expect("sparse"));
    }
}
