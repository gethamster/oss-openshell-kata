# Workspace helper protocol

`kata-workspace` is the helper inside each guest that Hamster OSS uses for
commands, file operations and workspace moves. This page is its contract.

## Images

Normal OpenShell workloads can use [the standard image](../runtime/Dockerfile.standard),
which runs as UID/GID 1000 and includes the same workspace helper without a Docker
daemon. Its Docker CLI wrappers execute help/version requests locally. A command
that needs a daemon records a `docker` capability request and returns status 125;
the application owner decides whether to move the authorized session to a microVM.
This image does not change the driver's microVM-only compute contract.

## Capability requests and cancellation

`kata-workspace capability <command-uuid>` returns that command's request or
`null`; `capabilities` lists pending requests and `capability-ack <uuid>` removes
one. A helper-managed command and its descendants are interrupted before status
125 is returned. Cancellation publishes a durable request to the command's
controller, including its retained PID and start identity. The controller verifies
that identity against its own launch record and acknowledges only after draining
its descendants. This does not require cross-process executable inspection.
The controller retains orphaned descendants as a Linux subreaper,
reaps any that exit while the command runs (so a killed background process never
remains a zombie), signals only its own unreaped children, and waits for all of
them to exit. It
requires neither pidfds nor process-group signals, which normal OpenShell
workloads prohibit. A failed drain retains evidence and blocks frozen export.
A later `quiesce` can reconcile it only after a fresh scan proves the entire process
namespace has no remaining workload and retained cancellation identities match;
the failure marker is retained under a
reconciled name. Thawing or reconnecting alone never clears the failure.

## Holding, quiescing and thawing

`hold <uuid>` keeps an interrupted owner workload available for file transfer.
`quiesce` blocks new helper commands, stops managed descendants,
and requests each holder to stop itself while keeping the sandbox main alive.
Export verifies the holder's retained PID/start identity and kernel stopped state;
a writable holder record cannot exempt a running process.
`quiesce-export` performs quiescence and streams the archive within one already
admitted command. The source files remain intact on failure. Recovery must restore
an authorized running transport before using `thaw`; do not recreate or discard
the authoritative source to conceal failure. `thaw` permits new helper commands
and leaves stopped holders in place until normal sandbox stop/restart or deletion.
It never signals a PID selected by a workspace record.

## Workspace export and import

`export` and `import` stream deterministic USTAR workspace archives for runtime
moves. They retain hidden files and executable permissions, allow relative
symlinks contained by `/sandbox` and normalized absolute symlinks (such as a toolchain
or virtual environment interpreter in the image), carried as link text and never
followed, and reject hard links, extensions, duplicate paths, escaping relative links
and escapes. Export leaves out sockets, FIFOs and device files, which exist only at
runtime, and names each one on standard error; import still refuses them. Each archive is bounded to 1 GiB of content and
100,000 entries. Import validates in a private staging directory before replacing
the candidate's user files; retries replace the same data. Helper process records
and freeze markers never transfer. This guest convenience protocol is separate
from the host-enforced upload/download interface and its stricter archive limits.
