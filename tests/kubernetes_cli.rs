use std::process::Command;

#[test]
fn operator_storage_class_is_required_before_any_kubernetes_mutation() {
    let root = tempfile::tempdir().expect("private fixture");
    let state = root.path().canonicalize().expect("canonical fixture");
    let output = Command::new(env!("CARGO_BIN_EXE_kata-kubernetes"))
        .args([
            "create",
            &uuid::Uuid::new_v4().to_string(),
            "--proof-nonce",
            &uuid::Uuid::new_v4().to_string(),
        ])
        .env_clear()
        .env("OPENSHELL_KATA_STATE_DIR", &state)
        .env("OPENSHELL_KATA_WORKSPACE", "tenant")
        .env(
            "OPENSHELL_KATA_GUEST_IMAGE",
            format!("registry.example/guest@sha256:{}", "a".repeat(64)),
        )
        .env("OPENSHELL_KATA_GUEST_NETWORK_CIDR", "10.176.0.0/16")
        .output()
        .expect("launcher subprocess");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("explicit operator storage class required"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Run the launcher's workspace grant lookup against a fake `kubectl` that
/// prints `namespace` for the namespace read, or fails when it is `None`.
fn workspace_origin(namespace: Option<serde_json::Value>) -> std::process::Output {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().expect("private fixture");
    let kubectl = root.path().join("kubectl");
    let body = match namespace {
        // `kubectl get --ignore-not-found` prints nothing for an absent namespace.
        Some(serde_json::Value::Null) => String::new(),
        Some(value) => format!("printf '%s\\n' '{value}'\n"),
        None => "echo 'Unable to connect to the server: i/o timeout' >&2\nexit 1\n".into(),
    };
    std::fs::write(&kubectl, format!("#!/bin/sh\n{body}")).expect("fake kubectl");
    std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o700))
        .expect("fake kubectl mode");
    Command::new(env!("CARGO_BIN_EXE_kata-kubernetes"))
        .args(["workspace-origin", "tenant-a"])
        .env_clear()
        .env("PATH", root.path())
        .output()
        .expect("launcher subprocess")
}

fn tenant_namespace(origin: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"metadata":{
        "labels":{"platform.tryhamster.dev/tenant":"tenant-a","platform.tryhamster.dev/role":"sandbox"},
        "annotations":{"openshell-kata.io/workspace-origin":origin}
    }})
}

#[test]
fn a_malformed_workspace_origin_is_answered_as_a_completed_refusal() {
    for malformed in [
        serde_json::json!("team-a.example.com"),
        serde_json::json!("10.0.0.1:443"),
        serde_json::json!(443),
    ] {
        let output = workspace_origin(Some(tenant_namespace(malformed.clone())));
        assert!(output.status.success(), "{malformed}: {output:?}");
        let answer: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("launcher answer");
        assert!(answer["origin"].is_null(), "{answer}");
        assert!(answer["refusal"].is_string(), "{answer}");
    }
    let granted = workspace_origin(Some(tenant_namespace(serde_json::json!(
        "team-a.example.com:443"
    ))));
    assert!(granted.status.success(), "{granted:?}");
    let answer: serde_json::Value =
        serde_json::from_slice(&granted.stdout).expect("launcher answer");
    assert_eq!(
        answer,
        serde_json::json!({"origin":{"host":"team-a.example.com","port":443}})
    );
}

#[test]
fn a_failed_namespace_read_is_a_failed_lookup_not_a_refusal() {
    let output = workspace_origin(None);
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

fn assert_refusal(output: &std::process::Output, reason: &str) {
    assert!(output.status.success(), "{output:?}");
    let answer: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("launcher answer");
    assert!(answer["origin"].is_null(), "{answer}");
    assert!(
        answer["refusal"]
            .as_str()
            .is_some_and(|r| r.contains(reason)),
        "{answer}"
    );
}

#[test]
fn an_absent_workspace_namespace_is_a_completed_refusal() {
    assert_refusal(&workspace_origin(Some(serde_json::Value::Null)), "absent");
}

#[test]
fn a_mislabeled_workspace_namespace_is_a_completed_refusal() {
    let mut namespace = tenant_namespace(serde_json::json!("team-a.example.com:443"));
    namespace["metadata"]["labels"]["platform.tryhamster.dev/tenant"] = "tenant-b".into();
    assert_refusal(&workspace_origin(Some(namespace)), "ownership differs");
}
