# Configuration

How an operator configures the microVM driver: the VM policy, resource profiles,
file transfers and the Kubernetes profile. The README has the overview.

## Policy contract

The operator chooses an immutable JSON profile with `--vm-policy`. The native
OpenShell policy may narrow its TCP destination ceiling; it cannot expand it.
An empty native network policy denies all egress even if the operator profile
permits destinations. The compiler rejects unsupported native filesystem,
Landlock, process-identity, binary-identity, L7, and credential requirements.
Attached OpenShell provider credentials are supported only through inspected
REST endpoints: the host broker terminates guest TLS with a per-sandbox CA and
substitutes placeholders, so real credentials never enter the guest (see
[the enforcement contract](ENFORCEMENT_CONTRACT.md#provider-credentials-are-injected-by-the-host-broker)).

## Resource profiles

The local resource profile is one vCPU, 2048 MiB guest RAM and 2048 MiB writable disk.
The host reserves another 256 MiB for the Kata runtime, so both enclosing host
cgroups are capped at 2304 MiB while the guest remains limited to 2048 MiB.
The `build` profile grants 16 vCPUs, 48 GiB guest RAM and 32 GiB private disk;
its host memory cap is 49.5 GiB. Select it with `--resource-profile build`
and [the matching operator policy](../examples/build-vm.json).
The native `foundry-build` profile (32 vCPU, 131072 MiB RAM, 262144 MiB disk)
reserves the larger of 256 MiB and 1/32 of guest RAM, so its host caps are
135168 MiB. The guest disk uses host direct I/O, so guest writes are not
charged to that margin as host page cache.
Unsupported capacities fail before launch. The VM lifetime is configurable and
continues across stop/start. See [the enforcement contract](ENFORCEMENT_CONTRACT.md)
for the exact semantics and qualification matrix.

## File transfers

OpenShell upload/download uses validated regular-file and directory archives.
Links, special files, extension headers, ambiguous paths and quota violations
are rejected. Two transfers can run per VM; idle and total-stage deadlines are
bounded. Raw SFTP is rejected in enforced mode. Ordinary command output is not a
file-transfer API and is not subject to archive quotas.

## Kubernetes profile

The [Kubernetes profile](HOSTED.md) uses the same adapter and the Rust
`kata-kubernetes` launcher, with explicit operator-owned image, private network
range and recovery settings. Its current network capability is deny-all guest
egress; the local TCP broker is a separate capability. `kata-operator` handles
trusted startup preparation and socket readiness without Python. Both guest
recipes include `kata-workspace` for Hamster OSS command and file operations and protocol
compatibility checks. When layering a new Hamster OSS environment with
`runtime/Dockerfile.layer`, pass `--build-arg WORKSPACE_HELPER_IMAGE=<image@sha256:...>`
to reuse the static helper from an already-qualified guest image. The default
builds the helper from this checkout. Release records must retain both the base
and helper image digests; layer smoke checks still run.
