//! Docker requests are retained separately from untrusted command output.
use super::{Workspace, files, process};
use anyhow::{Context, Result, ensure};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::Command,
};
use uuid::Uuid;

const SUFFIX: &str = ".capability.json";

/// An invocation requiring a Docker-capable runtime, bound to one command UUID.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRequest {
    pub version: u32,
    pub capability: String,
    pub command_id: String,
}

/// The request as stored: the published request and, from this version on, the
/// Docker command that made it (redacted, bounded). The command stays out of the
/// published request, whose fields readers outside the sandbox check exactly; it is
/// read alone with [`command`].
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StoredRequest {
    version: u32,
    capability: String,
    command_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command: Option<String>,
}

/// Read one bounded capability request without following filesystem links.
pub fn read(workspace: &Workspace, id: &str) -> Result<Option<CapabilityRequest>> {
    Ok(stored(workspace, id)?.map(|request| CapabilityRequest {
        version: request.version,
        capability: request.capability,
        command_id: request.command_id,
    }))
}

/// The redacted Docker command that made request `id`, when it recorded one.
pub fn command(workspace: &Workspace, id: &str) -> Result<Option<String>> {
    Ok(stored(workspace, id)?.and_then(|request| request.command))
}

fn stored(workspace: &Workspace, id: &str) -> Result<Option<StoredRequest>> {
    process::validate_id(id)?;
    let directory = process::process_directory(workspace)?;
    let mut options = files::private_file_options();
    options.read(true).follow(FollowSymlinks::No);
    let file = match directory.open_with(format!("{id}{SUFFIX}"), &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        file.metadata()?.is_file() && file.metadata()?.len() <= 1024,
        "invalid capability request"
    );
    let mut bytes = Vec::new();
    file.take(1025).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024, "capability request too large");
    let request: StoredRequest = serde_json::from_slice(&bytes)?;
    ensure!(
        request.version == 1 && request.capability == "docker" && request.command_id == id,
        "invalid capability request"
    );
    Ok(Some(request))
}

/// List pending requests, including commands launched by a thread workload itself.
pub fn pending(workspace: &Workspace) -> Result<Vec<CapabilityRequest>> {
    let directory = process::process_directory(workspace)?;
    let mut ids = Vec::new();
    for entry in directory.entries()? {
        let name = entry?.file_name();
        if let Some(id) = name.to_str().and_then(|name| name.strip_suffix(SUFFIX)) {
            process::validate_id(id)?;
            ids.push(id.to_owned());
        }
        ensure!(ids.len() <= 4096, "too many capability requests");
    }
    ids.sort();
    ids.into_iter()
        .filter_map(|id| read(workspace, &id).transpose())
        .collect()
}

/// Acknowledge a successfully handled request; retries are harmless.
pub fn acknowledge(workspace: &Workspace, id: &str) -> Result<()> {
    process::validate_id(id)?;
    let directory = process::process_directory(workspace)?;
    match directory.remove_file(format!("{id}{SUFFIX}")) {
        Ok(()) => files::sync_directory(&directory),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Execute local CLI information requests or retain a Docker runtime request.
pub fn request_docker(workspace: &Workspace, args: &[String], compose: bool) -> Result<i32> {
    if local_information(args, compose) {
        let executable = if compose {
            "/usr/libexec/openshell/docker-compose"
        } else {
            "/usr/libexec/openshell/docker"
        };
        return Ok(Command::new(executable)
            .args(args)
            .status()
            .context("run Docker CLI information request")?
            .code()
            .unwrap_or(1));
    }
    let managed = std::env::var("OPENSHELL_WORKSPACE_COMMAND_ID").ok();
    let id = managed
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    process::validate_id(&id)?;
    let request = StoredRequest {
        version: 1,
        capability: "docker".into(),
        command_id: id.clone(),
        command: Some(redacted_command(args, compose)),
    };
    let directory = process::process_directory(workspace)?;
    let staged = format!(".capability-{}", Uuid::new_v4());
    let mut options = files::private_file_options();
    options.write(true).create_new(true);
    let mut file = directory.open_with(&staged, &options)?;
    file.write_all(&serde_json::to_vec(&request)?)?;
    file.sync_all()?;
    directory.rename(&staged, &directory, format!("{id}{SUFFIX}"))?;
    files::sync_directory(&directory)?;
    eprintln!(
        "Docker requires moving this session to the Docker-capable sandbox; this command was interrupted and has not been replayed."
    );
    if managed.is_some() {
        process::kill(workspace, &id)?;
        // Do not return into a compound shell command while its controller is
        // handling cancellation. The verified controller terminates the group.
        loop {
            std::thread::park();
        }
    }
    Ok(125)
}

/// The longest command a request records, in characters; the request file holds 1 KiB.
const COMMAND_CHARS: usize = 160;

/// Options whose next argument is a value that may hold a secret.
const SECRET_VALUE_OPTIONS: &[&str] = &[
    "-e",
    "--env",
    "--build-arg",
    "--secret",
    "--password",
    "--token",
    "--label",
    "-l",
];

/// Words that mark a `name=value` argument or option as holding a secret.
const SECRET_NAMES: &[&str] = &[
    "pass",
    "secret",
    "token",
    "key",
    "auth",
    "credential",
    "cookie",
    "session",
    "private",
];

/// Prefixes of well-known credentials.
const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "sk-",
    "xox",
    "AKIA",
    "AIza",
    "eyJ",
];

/// The Docker command as people read it, with anything that may be a secret replaced by
/// `…`: values of environment and secret options, `name=value` pairs whose name sounds
/// secret, credentials in URLs and well-known tokens. Bounded to [`COMMAND_CHARS`].
pub fn redacted_command(args: &[String], compose: bool) -> String {
    let mut words = vec![if compose { "docker-compose" } else { "docker" }.to_owned()];
    let mut hide_next = false;
    for arg in args {
        let word = if std::mem::take(&mut hide_next) {
            hide_value(arg)
        } else if SECRET_VALUE_OPTIONS.contains(&arg.as_str()) {
            hide_next = true;
            arg.clone()
        } else if let Some((name, _)) = arg.split_once('=') {
            if name.starts_with('-') && SECRET_VALUE_OPTIONS.contains(&name) || secret_name(name) {
                format!("{name}=…")
            } else {
                hide_url_credentials(arg)
            }
        } else if secret_token(arg) {
            "…".to_owned()
        } else {
            hide_url_credentials(arg)
        };
        words.push(word.replace(['\n', '\r', '\t'], " "));
    }
    let line = words.join(" ");
    if line.chars().count() <= COMMAND_CHARS {
        return line;
    }
    let mut short: String = line.chars().take(COMMAND_CHARS - 1).collect();
    short.push('…');
    short
}

/// An option's value: `NAME=value` keeps its name, anything else is hidden.
fn hide_value(value: &str) -> String {
    match value.split_once('=') {
        Some((name, _)) => format!("{name}=…"),
        None if value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') =>
        {
            // `-e NAME` passes the caller's own value: the name alone is no secret.
            value.to_owned()
        }
        None => "…".to_owned(),
    }
}

fn secret_name(name: &str) -> bool {
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    SECRET_NAMES.iter().any(|word| name.contains(word))
}

fn secret_token(arg: &str) -> bool {
    SECRET_PREFIXES
        .iter()
        .any(|prefix| arg.starts_with(prefix) && arg.len() > prefix.len() + 8)
        || (arg.len() >= 32
            && arg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '='))
            && arg.chars().any(|c| c.is_ascii_digit())
            && arg.chars().any(|c| c.is_ascii_alphabetic()))
}

/// `scheme://user:password@host` keeps only the scheme and host.
fn hide_url_credentials(arg: &str) -> String {
    let Some((scheme, rest)) = arg.split_once("://") else {
        return arg.to_owned();
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}://…@{}", &rest[at + 1..]),
        None => arg.to_owned(),
    }
}

fn local_information(args: &[String], compose: bool) -> bool {
    args.is_empty()
        || matches!(args, [one] if one == "--help" || one == "-h" || one == "--version" || one == "-v" || (compose && one == "version"))
        || matches!(args, [command, ..] if matches!(command.as_str(), "help" | "version"))
        || matches!(args, [command, subcommand, ..] if !compose && command == "compose" && matches!(subcommand.as_str(), "help" | "version"))
        || matches!(args, [one, two] if !compose && one == "compose" && matches!(two.as_str(), "version" | "--help" | "-h"))
        || matches!(args, [_, help] if matches!(help.as_str(), "--help" | "-h"))
        || matches!(args, [group, _, help] if !compose
            && matches!(group.as_str(), "compose" | "buildx" | "container" | "image" | "network" | "volume" | "system" | "context" | "plugin" | "manifest" | "service" | "stack" | "swarm" | "node" | "secret" | "config" | "trust")
            && matches!(help.as_str(), "--help" | "-h"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redacted(args: &[&str], compose: bool) -> String {
        redacted_command(
            &args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>(),
            compose,
        )
    }

    /// The command is stored with the request but never published with it: readers
    /// outside the sandbox check the request's fields exactly. A request from an older
    /// helper, without a command, still reads.
    #[test]
    fn a_request_keeps_its_command_apart_from_the_published_request() {
        let root = tempfile::tempdir().expect("root");
        let workspace = Workspace::open(root.path()).expect("workspace");
        let args = ["compose", "up", "-e", "TOKEN=x"].map(String::from);
        assert_eq!(
            request_docker(&workspace, &args, false).expect("request"),
            125
        );
        let [request] = pending(&workspace)
            .expect("pending")
            .try_into()
            .expect("one");
        assert_eq!(
            serde_json::to_value(&request).expect("json"),
            serde_json::json!({"version":1,"capability":"docker","command_id":request.command_id})
        );
        assert_eq!(
            command(&workspace, &request.command_id)
                .expect("command")
                .as_deref(),
            Some("docker compose up -e TOKEN=…")
        );
        let older = Uuid::new_v4().to_string();
        let directory = process::process_directory(&workspace).expect("directory");
        let mut options = files::private_file_options();
        options.write(true).create_new(true);
        directory
            .open_with(format!("{older}{SUFFIX}"), &options)
            .expect("older request")
            .write_all(
                format!(r#"{{"version":1,"capability":"docker","command_id":"{older}"}}"#)
                    .as_bytes(),
            )
            .expect("write");
        assert!(read(&workspace, &older).expect("read").is_some());
        assert_eq!(command(&workspace, &older).expect("command"), None);
        assert_eq!(
            command(&workspace, &Uuid::new_v4().to_string()).expect("gone"),
            None
        );
    }

    #[test]
    fn a_recorded_command_hides_anything_that_may_be_a_secret() {
        assert_eq!(
            redacted(&["compose", "up", "-d"], false),
            "docker compose up -d"
        );
        assert_eq!(
            redacted(&["up", "--build"], true),
            "docker-compose up --build"
        );
        assert_eq!(
            redacted(
                &[
                    "run",
                    "-e",
                    "DATABASE_URL=postgres://app:hunter2@db/app",
                    "-e",
                    "HOME",
                    "--env=API_TOKEN=abc",
                    "alpine"
                ],
                false
            ),
            "docker run -e DATABASE_URL=… -e HOME --env=… alpine"
        );
        assert_eq!(
            redacted(
                &[
                    "login",
                    "--password",
                    "hunter2",
                    "-u",
                    "lena",
                    "registry.example.com"
                ],
                false
            ),
            "docker login --password … -u lena registry.example.com"
        );
        assert_eq!(
            redacted(
                &[
                    "build",
                    "--build-arg",
                    "NPM_TOKEN=npm_abc",
                    "GITHUB_TOKEN=x",
                    "."
                ],
                false
            ),
            "docker build --build-arg NPM_TOKEN=… GITHUB_TOKEN=… ."
        );
        assert_eq!(
            redacted(
                &["pull", "https://lena:s3cret@registry.example.com/app:1"],
                false
            ),
            "docker pull https://…@registry.example.com/app:1"
        );
        assert_eq!(
            redacted(
                &[
                    "run",
                    "alpine",
                    "echo",
                    "ghp_0123456789abcdefghij",
                    "3f9a8c7e6d5b4a39281706f5e4d3c2b1a0"
                ],
                false
            ),
            "docker run alpine echo … …"
        );
        let long = redacted(&["run", &"a".repeat(400)], false);
        assert_eq!(long.chars().count(), COMMAND_CHARS);
        assert!(long.ends_with('…'));
        assert_eq!(redacted(&["run", "x\ny"], false), "docker run x y");
    }
    #[test]
    fn only_local_information_avoids_a_runtime_request() {
        for (args, compose, expected) in [
            (vec![], false, true),
            (vec!["--version"], false, true),
            (vec!["compose", "version"], false, true),
            (vec!["info"], false, false),
            (vec!["version"], false, true),
            (vec!["help"], false, true),
            (vec!["help", "build"], false, true),
            (vec!["compose", "help"], false, true),
            (vec!["compose", "help", "build"], false, true),
            (vec!["version"], true, true),
            (vec!["compose", "up"], false, false),
            (vec!["run", "--help"], false, true),
            (vec!["run", "alpine", "--help"], false, false),
            (vec!["compose", "up", "--help"], false, true),
        ] {
            let args = args.into_iter().map(String::from).collect::<Vec<_>>();
            assert_eq!(local_information(&args, compose), expected, "{args:?}");
        }
    }
}
