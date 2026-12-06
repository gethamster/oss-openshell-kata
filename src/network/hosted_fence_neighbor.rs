//! Seed AWS VPC CNI's host neighbor without admitting node-address ARP to a guest.
use super::{HostedFenceIntent, hosted_fence_runtime::GuardConfig};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{fs::File, os::fd::AsRawFd, path::Path, process::Command};

fn json(mut command: Command) -> Result<Value> {
    let output = command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()?;
    ensure!(
        output.status.success() && output.stdout.len() <= 131072,
        "bounded neighbor observation failed"
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn host_ip(config: &GuardConfig, args: &[&str]) -> Command {
    let mut command = Command::new(&config.ip_path);
    command.args(args);
    command
}

fn matching_peer<'a>(
    guest: &Value,
    hosts: &'a Value,
    interface: &str,
    guest_mac: &str,
    gateway_mac: &str,
) -> Result<&'a Value> {
    let guests = guest.as_array().context("guest link inventory missing")?;
    ensure!(guests.len() == 1, "one guest interface required");
    let guest = &guests[0];
    ensure!(
        guest["ifname"] == interface && guest["address"] == guest_mac,
        "guest interface differs from launch intent"
    );
    let index = guest["ifindex"].as_u64().context("guest index missing")?;
    let peer = guest["link_index"].as_u64().context("guest peer missing")?;
    let peers = hosts
        .as_array()
        .context("host link inventory missing")?
        .iter()
        .filter(|link| link["ifindex"].as_u64() == Some(peer))
        .collect::<Vec<_>>();
    ensure!(peers.len() == 1, "one host peer required");
    let host = peers[0];
    ensure!(
        host["link_index"].as_u64() == Some(index)
            && host["address"] == gateway_mac
            && host["linkinfo"]["info_kind"] == "veth",
        "host veth differs from launch intent"
    );
    let name = host["ifname"]
        .as_str()
        .context("host interface name missing")?;
    ensure!(
        !name.is_empty()
            && name.len() <= 15
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
        "invalid host interface name"
    );
    Ok(host)
}

pub(super) fn initialize(
    config: &GuardConfig,
    netns: &Path,
    intent: &HostedFenceIntent,
) -> Result<()> {
    // AWS uses a synthetic gateway, but host ARP requests use the node's IP.
    // The packet guard deliberately rejects those requests. Pin only the exact
    // CNI peer instead; deleting the veth also deletes this neighbor entry.
    if intent.gateway_ip != std::net::Ipv4Addr::new(169, 254, 1, 1) {
        return Ok(());
    }
    let namespace = File::open(netns)?;
    let target = format!(
        "--net=/proc/{}/fd/{}",
        std::process::id(),
        namespace.as_raw_fd()
    );
    let mut guest_command = Command::new(&config.nsenter_path);
    guest_command
        .arg(target)
        .arg("--")
        .arg(&config.ip_path)
        .args(["-j", "-details", "link", "show", "dev", &intent.interface]);
    let guest = json(guest_command)?;
    let hosts = json(host_ip(config, &["-j", "-details", "link", "show"]))?;
    let host = matching_peer(
        &guest,
        &hosts,
        &intent.interface,
        &intent.guest_mac,
        &intent.gateway_mac,
    )?;
    let name = host["ifname"]
        .as_str()
        .context("host interface name missing")?;
    let ip = intent.guest_ip.to_string();
    let routes = json(host_ip(config, &["-j", "-4", "route", "get", &ip]))?;
    let routes = routes.as_array().context("host route missing")?;
    ensure!(
        routes.len() == 1 && routes[0]["dev"] == name && routes[0]["gateway"].is_null(),
        "guest route does not use the exact host peer"
    );
    let status = host_ip(
        config,
        &[
            "neigh",
            "replace",
            &ip,
            "lladdr",
            &intent.guest_mac,
            "nud",
            "permanent",
            "dev",
            name,
        ],
    )
    .env_clear()
    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    .status()?;
    ensure!(status.success(), "could not initialize exact host neighbor");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_bidirectional_peer_and_exact_macs() -> Result<()> {
        let guest =
            json!([{"ifname":"eth0","address":"02:00:00:00:00:01","ifindex":3,"link_index":15}]);
        let host = json!([{"ifname":"eni123","address":"02:00:00:00:00:02","ifindex":15,"link_index":3,"linkinfo":{"info_kind":"veth"}}]);
        assert!(
            matching_peer(
                &guest,
                &host,
                "eth0",
                "02:00:00:00:00:01",
                "02:00:00:00:00:02"
            )
            .is_ok()
        );
        for (field, value) in [
            ("link_index", json!(4)),
            ("address", json!("00:00:00:00:00:00")),
            ("ifindex", json!(16)),
        ] {
            let mut wrong = host.clone();
            wrong[0][field] = value;
            assert!(
                matching_peer(
                    &guest,
                    &wrong,
                    "eth0",
                    "02:00:00:00:00:01",
                    "02:00:00:00:00:02"
                )
                .is_err()
            );
        }
        assert!(
            matching_peer(
                &guest,
                &json!([]),
                "eth0",
                "02:00:00:00:00:01",
                "02:00:00:00:00:02"
            )
            .is_err()
        );
        Ok(())
    }
}
