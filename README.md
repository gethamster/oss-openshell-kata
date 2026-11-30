# OpenShell microVM driver

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue)](LICENSE)
[![Works with OpenShell 0.1.6](https://img.shields.io/badge/OpenShell-0.1.6-lightgrey)](https://github.com/ai-openshell/openshell)

**A compute driver that runs each [OpenShell](https://github.com/ai-openshell/openshell)
sandbox as its own microVM, so agents can use Docker without access to the host.**

> [!NOTE]
> This is Hamster's driver for OpenShell, the sandbox runtime for AI agents created
> by NVIDIA. It is not a fork of OpenShell: it plugs into an unmodified OpenShell
> gateway as an external compute driver. Only OpenShell's protocol files are copied
> here; see [NOTICE](NOTICE).

## Who it is for

OpenShell's built-in drivers run sandboxes as containers. That is the right choice
for most agents, but an agent that needs to build images, run Docker Compose or
use a full operating system cannot do so safely in a container. This driver gives
each sandbox its own lightweight virtual machine, with Docker inside it.

[Hamster OSS][hamster-oss] uses it for delivery sandboxes whose work needs Docker.

## Security model

Everything inside the VM is treated as untrusted: its kernel, its root user, its
Docker daemon and every container it runs. Enforcement sits outside the VM:

- **Filesystem:** no host directories are mounted. Each sandbox has a capped
  private disk, and file transfers are validated and bounded, and never unpacked
  on the host.
- **CPU, memory and lifetime:** the host enforces the limits, with an independent
  watchdog for the VM's lifetime.
- **Network:** a host fence lets the VM reach only its own proxy. The proxy checks
  each destination against policy, resolves DNS outside the VM, blocks private
  addresses, and cuts existing connections when the policy changes.
- **Credentials:** a host broker adds provider credentials to approved requests,
  so real credentials never enter the VM.

A sandbox starts only after fresh checks of the host runtime, and the checks keep
running while it is up. A failed check closes access and stops the VM. The
[enforcement contract](docs/ENFORCEMENT_CONTRACT.md) gives the exact rules.

## How it works

```mermaid
flowchart TD
    gateway["OpenShell gateway<br/>unmodified"] -- "compute driver API" --> adapter
    subgraph host["Host"]
      adapter["Driver adapter<br/>admission and lifecycle"] --> runtime["containerd and<br/>microVM runtime"]
      broker["Network broker<br/>policy proxy, credential injection"]
    end
    runtime --> vm
    subgraph vm["microVM (untrusted)"]
      docker["Docker"] --- workload["Agent workload"]
      helper["Workspace helper"]
    end
    workload -- "only allowed route" --> broker
```

- The **adapter** receives sandbox requests from the OpenShell gateway, checks
  them against the operator's VM policy, and starts and stops VMs.
- **containerd** with the [Kata Containers](https://katacontainers.io) runtime
  runs each sandbox as a microVM.
- The **network broker** is the VM's only way out, and the place where
  credentials are added.
- The **workspace helper** in the VM handles commands, files and workspace moves
  for Hamster OSS ([protocol](docs/HELPER_PROTOCOL.md)).

## Quickstart (local development)

> [!IMPORTANT]
> The local setup targets an **Apple Silicon Mac with nested virtualization**. It
> needs [Lima](https://lima-vm.io) 2.2 or later, OpenSSH, the GitHub CLI and Rust
> 1.98 or later. It creates a dedicated Linux VM, downloads OpenShell 0.1.6 and the
> microVM runtime, and takes well over five minutes the first time. Other hosts
> need their own setup; see [runtime/](runtime/README.md).

```sh
cargo build --locked --bins
target/debug/kata-dev fetch-openshell
runtime/setup-local.sh
target/debug/kata-dev setup-gateway
target/debug/kata-dev services start --vm-policy "$(pwd)/examples/docker-vm.json"
target/debug/kata-dev e2e --policy "$(pwd)/scripts/e2e-native-policy.yaml"
```

Then use the normal OpenShell CLI through the isolated local configuration:

```sh
target/debug/kata-dev cli -- sandbox list
```

Credentials and state stay under `.local/`, and your own OpenShell and Docker
configuration is not changed. To clean up:

```sh
target/debug/kata-dev services stop
limactl delete --force openshell-kata-enforcement
```

## Configuration

The operator chooses an immutable VM policy with `--vm-policy`, such as
[`examples/docker-vm.json`](examples/docker-vm.json); an OpenShell sandbox policy
can narrow it but never widen it. Resource profiles set the VM size: `local` is
one vCPU, 2 GiB of memory and 2 GiB of disk, and `build` is 16 vCPUs, 48 GiB and
32 GiB. [docs/CONFIGURATION.md](docs/CONFIGURATION.md) covers policies, profiles,
file transfers and the Kubernetes profile.

## Documentation

- [Enforcement contract](docs/ENFORCEMENT_CONTRACT.md): what is enforced, where, and how it is qualified
- [Configuration](docs/CONFIGURATION.md): VM policy, resource profiles, file transfers, Kubernetes
- [Workspace helper protocol](docs/HELPER_PROTOCOL.md): commands, cancellation and workspace moves inside the VM
- [Kubernetes profile](docs/HOSTED.md): running the driver on Kubernetes nodes
- [Porting notes](docs/PORTING.md): checking a new OpenShell version

## How it fits with Hamster OSS

| Repository | What it is |
| --- | --- |
| [Hamster OSS][hamster-oss] | Studio, Chief, threads and the installer |
| [Adam][adam] | The Rust agent framework Chief and delivery sandboxes are built on |
| [OpenShell (Hamster fork)][openshell] | Policy-enforced sandboxes for agents |
| [OpenShell microVM driver][repo] (this one) | Runs a sandbox as its own microVM |

## Credits

Built on [OpenShell](https://github.com/ai-openshell/openshell) (created by NVIDIA),
[Kata Containers](https://katacontainers.io), [containerd](https://containerd.io)
and [Lima](https://lima-vm.io).

## Contributing and security

Contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) covers the setup
and checks. Report bugs in [GitHub Issues][issues], and security problems
privately as [SECURITY.md](SECURITY.md) explains. Everyone taking part follows our
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

This driver, including Hamster-authored additions and modifications, is open
source under the [Apache License 2.0](LICENSE). NVIDIA copyright notices and the
[original upstream license](LICENSE-UPSTREAM) are preserved, and the vendored
OpenShell protocol keeps its [own license](proto/LICENSE) and provenance.

<!-- Repository addresses. When a repository is renamed, change it here. -->
[repo]: https://github.com/gethamster/oss-openshell-kata
[issues]: https://github.com/gethamster/oss-openshell-kata/issues
[hamster-oss]: https://github.com/gethamster/oss-system
[adam]: https://github.com/gethamster/adam
[openshell]: https://github.com/gethamster/oss-openshell
