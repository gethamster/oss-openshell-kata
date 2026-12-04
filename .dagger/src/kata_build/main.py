"""Build and retain the Kata adapter binaries for managed publication."""
import json
import tomllib
from typing import Annotated
import dagger
from dagger import DefaultPath, dag, function, object_type

RUST = "rust@sha256:620dbcd124499c59e2406d3741574b5c5838cf9eb9656f0c3a03948f79b02959"
UBUNTU = "ubuntu@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11"
PLATFORMS = {"linux/amd64": "linux-amd64", "linux/arm64": "linux-arm64"}
# The guest helper (kata-workspace) is copied into guest and enforcement images with
# an unknown C library, so it ships statically linked against musl, like
# runtime/build-linux.sh and the guest Dockerfiles build it.
MUSL = {"linux/amd64": "x86_64-unknown-linux-musl", "linux/arm64": "aarch64-unknown-linux-musl"}
TOOLCHAIN = "1.98.0"
# The cache volumes persist between builds of one project and branch (dagger.json
# declares the guard). Every cargo run holds scripts/cache-guard.sh's lock on the
# registry volume, stamps the source newer than any cached output (Git checkouts
# carry a 1970 mtime, which would make cargo reuse the previous commit's crate)
# and keeps each volume under its bound. Targets are keyed by platform, toolchain
# and profile. scripts/cache-guard-test.sh shows the stale build and the guard:
#   docker run --rm -v "$PWD/scripts:/scripts:ro" rust:1.98.0-bookworm sh /scripts/cache-guard-test.sh
CACHE_LOCK = "/usr/local/cargo/registry/.cache-guard.lock"
CACHE_BOUNDS = ["--bound", "/usr/local/cargo/registry", "8", "--bound", "/usr/local/cargo/git", "4",
                "--bound", "/target", "40"]


@object_type
class KataBuild:
    def container(self, platform: str, source: dagger.Directory, variables: str) -> dagger.Container:
        if platform not in PLATFORMS:
            raise ValueError("Use the enrolled native worker for macOS")
        toolchain = dag.container(platform=dagger.Platform(platform)).from_(RUST)
        result = (dag.container(platform=dagger.Platform(platform)).from_(UBUNTU)
                  .with_exec(["sh", "-ec", "apt-get update && apt-get install -y --no-install-recommends build-essential clang cmake ca-certificates git musl-tools openssh-client python3 python3-tomli pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*"])
                  .with_directory("/usr/local/rustup", toolchain.directory("/usr/local/rustup"))
                  .with_directory("/usr/local/cargo", toolchain.directory("/usr/local/cargo"))
                  .with_env_variable("PATH", "/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
                  .with_env_variable("RUSTUP_HOME", "/usr/local/rustup")
                  .with_env_variable("CARGO_HOME", "/usr/local/cargo")
                  .with_env_variable("RUSTUP_TOOLCHAIN", TOOLCHAIN)
                  .with_exec(["rustup", "target", "add", MUSL[platform]])
                  .with_mounted_cache("/usr/local/cargo/registry", dag.cache_volume("kata-cargo-registry"))
                  .with_mounted_cache("/usr/local/cargo/git", dag.cache_volume("kata-cargo-git"))
                  .with_mounted_cache("/target", dag.cache_volume(f"kata-target-{platform.replace('/', '-')}-{TOOLCHAIN}-release"))
                  .with_env_variable("CARGO_TARGET_DIR", "/target")
                  .with_env_variable("CARGO_INCREMENTAL", "1")
                  .with_env_variable("CC", "clang")
                  .with_env_variable("RUST_TEST_THREADS", "1")
                  .with_directory("/source", source, exclude=["target", ".git", "dist-native"])
                  .with_workdir("/source"))
        for name, value in json.loads(variables).items():
            if name in {"PATH", "HOME", "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_BUILD_JOBS", "CARGO_INCREMENTAL", "CC", "RUST_TEST_THREADS"}:
                raise ValueError("Variable conflicts with the pinned toolchain")
            result = result.with_env_variable(name, value)
        return result

    @staticmethod
    def guarded(command: list[str], *fresh: str) -> list[str]:
        """COMMAND under the cache guard; each FRESH file must come from this run."""
        checks = [arg for path in fresh for arg in ("--fresh", path)]
        return ["sh", "scripts/cache-guard.sh", "--lock", CACHE_LOCK, *CACHE_BOUNDS, *checks, "--", *command]

    @staticmethod
    async def binaries(source: dagger.Directory) -> list[str]:
        """The binaries scripts/package-managed.py ships: the package's and each src/bin target's."""
        package = tomllib.loads(await source.file("Cargo.toml").contents())["package"]["name"]
        targets = sorted(name[:-3] for name in await source.directory("src/bin").entries() if name.endswith(".rs"))
        return ["/target/release/" + name for name in [package, *targets]]

    @function
    async def test(self, platform: str, source: Annotated[dagger.Directory, DefaultPath("/")], variables: str = "{}") -> str:
        # One guarded run, so the second command reuses what the first compiled.
        return await (self.container(platform, source, variables)
                      .with_exec(self.guarded(["sh", "-ec", "cargo test --locked --release --all-targets --all-features"
                                               " && cargo run --locked --release --bin kata-dev -- verify-upstream"]))
                      .stdout())

    @staticmethod
    def static_helper(platform: str) -> tuple[str, str]:
        """The command that builds the static guest helper, and the file it writes."""
        target = MUSL[platform]
        variable = target.upper().replace("-", "_")
        command = (f"CC_{target.replace('-', '_')}=musl-gcc CARGO_TARGET_{variable}_RUSTFLAGS='-C target-feature=+crt-static'"
                   f" cargo build --locked --release --target {target} --bin kata-workspace")
        return command, f"/target/{target}/release/kata-workspace"

    @function
    async def build(self, platform: str, source: Annotated[dagger.Directory, DefaultPath("/")], variables: str = "{}") -> dagger.Directory:
        container = self.container(platform, source, variables)
        helper_command, helper = self.static_helper(platform)
        # One guarded run, so both builds hold the cache lock and each output is fresh.
        return (container
                .with_exec(self.guarded(["sh", "-ec", "cargo build --locked --release --all-features --bins && " + helper_command],
                                        *await self.binaries(source), helper))
                .with_exec(["python3", "scripts/package-managed.py", "--target-dir", "/target/release", "--platform", PLATFORMS[platform],
                            "--output", "/output", "--workspace-helper", helper])
                .directory("/output"))
