# Contributing to the OpenShell microVM driver

Thanks for your interest. Bug reports, fixes, documentation and ideas are all
welcome. Before you start on something large, open an issue so we can agree on
the approach first.

A problem in OpenShell itself, rather than in this driver, belongs
[upstream](https://github.com/ai-openshell/openshell).

## Development setup

You need Rust 1.98 or later (`rust-version` in `Cargo.toml`) and Git. Building and
the unit tests run on any machine:

```sh
cargo build --locked --bins
cargo test --locked --all-targets --all-features
```

Running real sandboxes needs a Linux host with the microVM runtime. The
[local setup](README.md#quickstart-local-development) creates one in Lima on an
Apple Silicon Mac with nested virtualization; [runtime/](runtime/README.md) has the
details for other hosts.

## Checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
cargo doc --locked --no-deps
cargo audit
target/debug/kata-dev verify-upstream   # the vendored OpenShell protocol matches its recorded source
```

The integration suite (`kata-dev e2e`) covers repeated 16 MiB uploads and
downloads with hash checks, concurrent commands, Dockerfile `RUN`, Compose, a
gateway HTTP preview, stop and start, retained files and deletion. A change to a
network or resource control also needs a negative test from root inside the guest;
passing parser tests is not enough. The
[enforcement contract](docs/ENFORCEMENT_CONTRACT.md) lists what each control must
prove.

To support a new OpenShell version, follow the [porting notes](docs/PORTING.md).

## Making a change

1. Fork the repository and create a branch from `main`.
2. Make the change, with tests. Keep it focused: one problem per pull request.
3. Run the checks above that apply.
4. Open a pull request and fill in the template: what changes, why, and how you
   checked it.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
`fix: …`, `feat: …`, `docs: …`, `refactor: …`, `test: …`, `chore: …`.

You are welcome to use a coding agent. `AGENTS.md` holds the instructions our own
agents follow; some of it describes the maintainers' workflow and does not apply
to outside contributors. You are responsible for every line you submit, and you
must be able to explain it.

## Contributor License Agreement

Before we can merge your first pull request, you sign our
[Contributor License Agreement](CLA.md) (CLA) once. To sign, reply on that
pull request with this exact sentence: "I have read the CLA Document and I
hereby sign the CLA". Your signature then covers all your later contributions
to Hamster's repositories. The agreement is based on the Apache Individual
Contributor License Agreement. You keep the copyright in your work, and you
grant Hamster a licence to use it, including the right to relicense it. To
sign on behalf of a company, contact max@tryhamster.com.

## Reporting bugs and security problems

Open bugs and feature requests as [GitHub issues](https://github.com/gethamster/oss-openshell-kata/issues),
using the templates. Report security problems privately, as
[SECURITY.md](SECURITY.md) explains; never in a public issue.

## Code of Conduct

Everyone taking part follows our [Code of Conduct](CODE_OF_CONDUCT.md).
