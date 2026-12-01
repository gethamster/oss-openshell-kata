//! Recovery and the workspace grant lookup on hosted brokered networking.
//!
//! A lookup that fails, times out or answers unreadably is not a refusal:
//! recovery must fail without deleting anything and keep the record, so it runs
//! again later. A malformed grant is a completed refusal and keeps the ordinary
//! retire handling, so one bad annotation never holds the whole adapter.

use clap::Parser;
use openshell_kata::{
    config::Config,
    driver::Driver,
    proto::openshell::{compute::v1 as c, sandbox::v1 as s},
    recovery::{Retained, Store},
};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

const IMAGE: &str = "registry.example/guest@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A fake trusted launcher that logs every call and answers the grant lookup
/// as `answer` says; every other action succeeds.
fn launcher(root: &Path, answer: &str) -> anyhow::Result<std::path::PathBuf> {
    let path = root.join("lifecycle");
    let calls = root.join("calls");
    fs::write(
        &path,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nif [ \"$1\" = workspace-origin ]; then\n{answer}\nfi\necho '{{}}'\n",
            calls.display()
        ),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

fn hosted_config(root: &Path, lifecycle: &Path) -> anyhow::Result<Config> {
    let network = root.join("network.json");
    fs::write(
        &network,
        serde_json::to_vec(&serde_json::json!({
            "version":1,"broker_namespace":"openshell-network",
            "broker_namespace_uid":"ea3293cf-4e1c-49a1-b558-ceba087503e6",
            "operator_ceiling":{},"baseline_denied_cidrs":[],
            "protected_hostname_suffixes":[],"authorization_lease_secs":30,
            "resolver_namespace_labels":{"kubernetes.io/metadata.name":"kube-system"},
            "resolver_pod_labels":{"k8s-app":"kube-dns"},
            "resolver_nameservers":["10.96.0.10"],
            "guard_namespace":"kata-system",
            "guard_namespace_uid":"6d62883f-fcb5-4b5e-a250-aaea50eeaf41",
            "guard_client_tls_config_file":"/private/guard.json",
            "inventory_file":"/private/inventory.json"
        }))?,
    )?;
    let mut config = Config::parse_from([
        "openshell-kata",
        "--socket",
        "/private/adapter.sock",
        "--gateway-ca",
        "/private/ca",
        "--lifecycle",
        lifecycle.to_str().expect("path"),
        "--runtime-profile",
        "kubernetes",
        "--guest-network-cidr",
        "10.176.0.0/16",
    ]);
    config.guest_image = Some(IMAGE.into());
    config.recovery_dir = Some(root.join("registry"));
    config.hosted_network_config = Some(network);
    config.validate()?;
    Ok(config)
}

fn retained() -> Retained {
    Retained::new(
        c::DriverSandbox {
            id: "kept".into(),
            workspace: "tenant-a".into(),
            spec: Some(c::DriverSandboxSpec {
                policy: Some(s::SandboxPolicy {
                    version: 1,
                    ..Default::default()
                }),
                template: Some(c::DriverSandboxTemplate {
                    image: IMAGE.into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
        "703852d9-6f8a-4feb-8ee6-b4e859856d84".into(),
        "generation".into(),
    )
}

/// Save one retained record, run recovery on a fresh adapter, and return the
/// result with the launcher calls it made and the records still on disk.
async fn recover_with(answer: &str) -> anyhow::Result<(anyhow::Result<()>, String, usize)> {
    let root = tempfile::tempdir()?;
    let lifecycle = launcher(root.path(), answer)?;
    let config = hosted_config(root.path(), &lifecycle)?;
    let registry = config.recovery_dir.clone().expect("registry");
    Store::new(registry.clone()).save(&retained())?;
    let result = Driver::new(Arc::new(config))?.recover().await;
    let calls = fs::read_to_string(root.path().join("calls")).unwrap_or_default();
    Ok((result, calls, fs::read_dir(registry)?.count()))
}

#[tokio::test]
async fn an_unavailable_grant_lookup_fails_recovery_and_keeps_storage_and_record()
-> anyhow::Result<()> {
    // A failed lookup (an API outage, timeout or 5xx), and one that answers unreadably.
    for answer in ["exit 1", "echo 'upstream connect error'; exit 0"] {
        let (result, calls, records) = recover_with(answer).await?;
        let error = result.expect_err("recovery must not proceed on an unchecked grant");
        assert!(
            format!("{error:#}").contains("record and storage are kept"),
            "{error:#}"
        );
        assert!(calls.contains("workspace-origin tenant-a"), "{calls}");
        assert!(
            !calls.lines().any(|call| call.starts_with("delete")),
            "an unavailable lookup must never delete the workspace: {calls}"
        );
        assert_eq!(records, 1, "the recovery record is kept for the next run");
    }
    Ok(())
}

#[tokio::test]
async fn a_malformed_grant_is_a_completed_refusal_and_is_retired() -> anyhow::Result<()> {
    let (result, calls, records) = recover_with(
        "echo '{\"origin\":null,\"refusal\":\"workspace origin port is invalid\"}'; exit 0",
    )
    .await?;
    result?;
    assert!(
        calls.lines().any(|call| call == "delete kept"),
        "a refused grant keeps today's retire handling: {calls}"
    );
    assert_eq!(records, 0);
    Ok(())
}

#[tokio::test]
async fn an_available_grant_recovers_without_deleting() -> anyhow::Result<()> {
    let (result, calls, records) =
        recover_with("echo '{\"origin\":{\"host\":\"team-a.example.com\",\"port\":443}}'; exit 0")
            .await?;
    result?;
    assert!(calls.lines().any(|call| call == "stop kept"), "{calls}");
    assert!(
        !calls.lines().any(|call| call.starts_with("delete")),
        "{calls}"
    );
    assert_eq!(records, 1);
    Ok(())
}

#[tokio::test]
async fn a_lookup_that_runs_past_its_deadline_fails_recovery_and_keeps_storage()
-> anyhow::Result<()> {
    let (result, calls, records) = recover_with("exec /bin/sleep 60").await?;
    let error = result.expect_err("a timed-out lookup is not a refusal");
    assert!(
        format!("{error:#}").contains("record and storage are kept"),
        "{error:#}"
    );
    assert!(
        !calls.lines().any(|call| call.starts_with("delete")),
        "a timed-out lookup must never delete the workspace: {calls}"
    );
    assert_eq!(records, 1);
    Ok(())
}

/// Through the real launcher: an absent workspace namespace is a completed
/// refusal, so recovery retires that record and the adapter keeps serving
/// instead of failing on every start.
#[tokio::test]
async fn an_absent_namespace_retires_the_record_and_does_not_block_recovery() -> anyhow::Result<()>
{
    let root = tempfile::tempdir()?;
    let bin = root.path().join("bin");
    fs::create_dir(&bin)?;
    let kubectl = bin.join("kubectl");
    // Every read finds nothing (`--ignore-not-found`); every write fails.
    fs::write(
        &kubectl,
        "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = get ] && exit 0; done\nexit 1\n",
    )?;
    fs::set_permissions(&kubectl, fs::Permissions::from_mode(0o700))?;
    let state = root.path().join("state");
    fs::create_dir(&state)?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
    let lifecycle = root.path().join("lifecycle");
    fs::write(
        &lifecycle,
        format!(
            "#!/bin/sh\nPATH='{}' OPENSHELL_KATA_STATE_DIR='{}' exec '{}' \"$@\"\n",
            bin.display(),
            state.canonicalize()?.display(),
            env!("CARGO_BIN_EXE_kata-kubernetes")
        ),
    )?;
    fs::set_permissions(&lifecycle, fs::Permissions::from_mode(0o700))?;
    let config = hosted_config(root.path(), &lifecycle)?;
    let registry = config.recovery_dir.clone().expect("registry");
    Store::new(registry).save(&retained())?;
    Driver::new(Arc::new(config))?.recover().await?;
    Ok(())
}
