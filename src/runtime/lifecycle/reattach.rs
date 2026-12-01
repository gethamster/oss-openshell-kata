//! Re-attach the host to a guest that kept running across an adapter restart.
//!
//! The adapter's restart ends the host's SSH tunnel to each guest (the tunnel
//! runs in the adapter service's process group), so nothing reaches a kept
//! guest until it is reopened. Adoption then ends what the previous generation
//! left under the sandbox user and proves, over the reopened tunnel, that
//! commands run and that nothing of that generation remains. Any failed step
//! fails adoption, and the adapter stops the guest instead.
use super::{Node, Record, StateDirectory, transport};
use anyhow::{Context, Result, bail};
use std::{process::Output, time::Duration};

/// Ends every process of the sandbox user except this shell and the SSH
/// session that runs it, and prints how many it signalled. Shell builtins
/// only, so the scan starts no process of its own. This also takes the
/// processes of Docker containers run as the sandbox user (`--user 1000`);
/// root-owned guest services and containers keep running.
const END_PREVIOUS_GENERATION: &str = r#"me=
while read -r key value rest; do [ "$key" = Uid: ] && me=$value && break; done < /proc/$$/status
[ -n "$me" ] || exit 2
ended=0
for entry in /proc/[0-9]*; do
  pid=${entry#/proc/}
  [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
  uid=
  { while read -r key value rest; do [ "$key" = Uid: ] && uid=$value && break; done < "$entry/status"; } 2>/dev/null
  [ "$uid" = "$me" ] || continue
  kill -KILL "$pid" 2>/dev/null && ended=$((ended + 1))
done
echo "ended $ended""#;

/// Counts the sandbox user's processes other than this shell and its session,
/// in the same way, after the previous generation was ended.
const REMAINING: &str = r#"me=
while read -r key value rest; do [ "$key" = Uid: ] && me=$value && break; done < /proc/$$/status
[ -n "$me" ] || exit 2
remaining=0
for entry in /proc/[0-9]*; do
  pid=${entry#/proc/}
  [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
  uid= state=
  { while read -r key value rest; do
      case $key in State:) state=$value ;; Uid:) uid=$value; break ;; esac
    done < "$entry/status"; } 2>/dev/null
  [ "$uid" = "$me" ] && [ "$state" != Z ] && remaining=$((remaining + 1))
done
echo "remaining $remaining""#;

const GUEST_COMMAND_TIMEOUT: Duration = Duration::from_secs(20);

/// The host operations re-attaching needs, apart so each can fail in tests.
pub(super) trait Guest {
    /// Reopen (or keep) the host's SSH tunnel to the guest.
    async fn open_tunnel(&self) -> Result<()>;
    /// Run one command in the guest as the sandbox user over that tunnel.
    async fn run(&self, command: &str) -> Result<Output>;
}

/// The node's own tunnel and SSH route for one retained guest.
pub(super) struct NodeGuest<'a> {
    pub node: &'a Node,
    pub state: &'a StateDirectory,
    pub id: &'a str,
    pub record: &'a Record,
}

impl Guest for NodeGuest<'_> {
    async fn open_tunnel(&self) -> Result<()> {
        transport::open_tunnel(
            self.node,
            self.state,
            self.id,
            &self.record.attachment.guest_ip.to_string(),
            &self.record.route.guest(None),
        )
        .await
    }
    async fn run(&self, command: &str) -> Result<Output> {
        let arguments = transport::guest_arguments(&self.record.route.guest(None), command)?;
        self.node
            .raw_command("ssh", &arguments, GUEST_COMMAND_TIMEOUT)
            .await
    }
}

/// Reopen the tunnel, end the previous generation and prove both worked.
pub(super) async fn reattach(guest: &impl Guest) -> Result<()> {
    guest
        .open_tunnel()
        .await
        .context("reopening the host tunnel to the kept guest")?;
    let ended = guest
        .run(END_PREVIOUS_GENERATION)
        .await
        .context("ending the previous generation's processes")?;
    report(&ended, "ended").context("ending the previous generation's processes")?;
    let remaining = guest
        .run(REMAINING)
        .await
        .context("checking the kept guest after ending the previous generation")?;
    match report(&remaining, "remaining")? {
        0 => Ok(()),
        count => bail!("{count} processes of the previous generation remain in the kept guest"),
    }
}

/// The count a guest script printed as `<label> <count>`, from a successful run.
fn report(output: &Output, label: &str) -> Result<u64> {
    if !output.status.success() {
        bail!(
            "guest command failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(512)
                .collect::<String>()
        );
    }
    let text = std::str::from_utf8(&output.stdout).context("guest output is not UTF-8")?;
    text.trim()
        .strip_prefix(label)
        .and_then(|count| count.trim().parse().ok())
        .with_context(|| format!("guest command did not report `{label} <count>`"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, process::ExitStatus, sync::Mutex};

    struct Fake {
        tunnel: Result<(), &'static str>,
        replies: Mutex<Vec<(i32, &'static str)>>,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(tunnel: Result<(), &'static str>, replies: Vec<(i32, &'static str)>) -> Self {
            Self {
                tunnel,
                replies: Mutex::new(replies),
                calls: Mutex::default(),
            }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl Guest for Fake {
        async fn open_tunnel(&self) -> Result<()> {
            self.calls.lock().expect("calls").push("tunnel".into());
            self.tunnel.map_err(anyhow::Error::msg)
        }
        async fn run(&self, command: &str) -> Result<Output> {
            let name = if command == END_PREVIOUS_GENERATION {
                "end"
            } else {
                "remaining"
            };
            self.calls.lock().expect("calls").push(name.into());
            let (code, stdout) = self.replies.lock().expect("replies").remove(0);
            Ok(Output {
                status: ExitStatus::from_raw(code << 8),
                stdout: stdout.as_bytes().to_vec(),
                stderr: if code == 0 {
                    Vec::new()
                } else {
                    b"Connection refused".to_vec()
                },
            })
        }
    }

    #[tokio::test]
    async fn reattach_reopens_the_tunnel_ends_the_previous_generation_and_proves_it() {
        let guest = Fake::new(Ok(()), vec![(0, "ended 7\n"), (0, "remaining 0\n")]);
        reattach(&guest).await.expect("re-attached");
        assert_eq!(guest.calls(), ["tunnel", "end", "remaining"]);
    }

    /// Canary on Foundry, 1 December 2026: the adapter restart had closed the
    /// host tunnel, so nothing reached the kept guest.
    #[tokio::test]
    async fn a_tunnel_that_cannot_be_reopened_fails_adoption_before_any_command() {
        let guest = Fake::new(Err("ssh: connect to host refused"), Vec::new());
        let error = reattach(&guest).await.expect_err("adoption fails");
        assert!(format!("{error:#}").contains("reopening the host tunnel"));
        assert_eq!(guest.calls(), ["tunnel"]);
    }

    /// The same canary: the kill reached no guest and failed silently.
    #[tokio::test]
    async fn a_kill_that_did_not_run_fails_adoption() {
        for reply in [(255, ""), (0, ""), (0, "ended\n")] {
            let guest = Fake::new(Ok(()), vec![reply]);
            let error = reattach(&guest).await.expect_err("adoption fails");
            assert!(
                format!("{error:#}").contains("ending the previous generation"),
                "{error:#}"
            );
            assert_eq!(guest.calls(), ["tunnel", "end"]);
        }
    }

    #[tokio::test]
    async fn processes_left_after_the_kill_fail_adoption() {
        for reply in [(0, "remaining 2\n"), (255, "")] {
            let guest = Fake::new(Ok(()), vec![(0, "ended 3\n"), reply]);
            assert!(reattach(&guest).await.is_err());
            assert_eq!(guest.calls(), ["tunnel", "end", "remaining"]);
        }
    }

    /// The scripts run under a POSIX shell; parse them without running them,
    /// since they signal every process of the calling user.
    #[test]
    fn guest_scripts_are_valid_shell() {
        for script in [END_PREVIOUS_GENERATION, REMAINING] {
            let status = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .status()
                .expect("sh");
            assert!(status.success());
        }
    }
}
