//! Admission floor for the native thin pool's sparse backing file.
//!
//! The pool's data file is sparse, so the pool can promise more than its host
//! filesystem still holds. Its metadata file is preallocated and dm-thin never
//! maps a block whose data write failed, so a host `ENOSPC` fails the guest
//! write with an I/O error, as `error_if_no_space` does, without corrupting the
//! pool. This floor keeps that the exception: a new guest is admitted only while
//! the host can still hold its whole disk.
use super::{Context, Node, NodeTransport, Result, Settings, args, bail};

/// Installed native node configuration that records the retained pool directory.
const NODE_CONFIG: &str = "/etc/openshell-kata/node.json";
const MIB: u64 = 1024 * 1024;

pub(super) async fn admit_host_storage(
    node: &Node,
    settings: &Settings,
    disk_mib: u64,
) -> Result<()> {
    // Lima's disposable pool has no installed node configuration.
    if settings.node_transport != NodeTransport::LinuxLocal {
        return Ok(());
    }
    let config = node.node(&args(&["cat", NODE_CONFIG])).await?;
    let pool = pool_directory(&config.stdout)?;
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
    let floor = disk_mib
        .checked_mul(MIB)
        .context("guest disk floor overflows")?;
    if free < floor {
        tracing::warn!(
            free_bytes = free,
            floor_bytes = floor,
            "thin pool host filesystem is below its admission floor; refusing new guests"
        );
        bail!(
            "thin pool host filesystem has {free} bytes free, below the {floor}-byte \
             admission floor of one full guest disk; refusing new guests"
        );
    }
    Ok(())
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

    /// A node that reports a pool directory with `free_blocks` 4 KiB blocks free.
    fn fixture_node(files: &tempfile::TempDir, free_blocks: u64) -> (Node, std::path::PathBuf) {
        let calls = files.path().join("calls");
        let runner = files.path().join("node.sh");
        std::fs::write(
            &runner,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{calls}'\ncase \"$1\" in\n\
                 cat) echo '{{\"pool\":{{\"path\":\"/var/lib/system/kata/pool\"}}}}' ;;\n\
                 stat) echo '{free_blocks} 4096' ;;\nesac\n",
                calls = calls.display()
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
    async fn new_guest_needs_room_for_its_whole_disk_on_the_pool_host() {
        let files = tempfile::tempdir().expect("fixture directory");
        let disk_mib = 262_144;
        let floor_blocks = disk_mib * MIB / 4096;
        let (node, calls) = fixture_node(&files, floor_blocks);
        admit_host_storage(&node, &settings(NodeTransport::LinuxLocal), disk_mib)
            .await
            .expect("exactly one guest disk free is admitted");
        assert_eq!(
            std::fs::read_to_string(&calls).expect("calls"),
            "cat /etc/openshell-kata/node.json\n\
             stat --file-system --format=%a %S -- /var/lib/system/kata/pool\n"
        );
        let (node, _) = fixture_node(&files, floor_blocks - 1);
        let error = admit_host_storage(&node, &settings(NodeTransport::LinuxLocal), disk_mib)
            .await
            .expect_err("one block short of a guest disk is refused");
        assert!(format!("{error:#}").contains("below the 274877906944-byte admission floor"));
    }

    #[tokio::test]
    async fn lima_disposable_pool_is_not_asked() {
        let files = tempfile::tempdir().expect("fixture directory");
        let (node, calls) = fixture_node(&files, 0);
        admit_host_storage(&node, &settings(NodeTransport::Lima), 262_144)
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
    }
}
