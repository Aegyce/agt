//! Scaffolding generator for `agt init`.

use std::{fs, io::Write, path::Path};

use crate::{
    PackageError,
    guard::python_version,
    invalid,
    spec::{ARCHITECTURE, AgentKind, identifier},
};

const CC_BY_NC_4_0_LICENSE: &str = include_str!("../LICENSE");

/// Take the local publisher from the creating machine once. Packing, verifying
/// and installing read the stored source and never consult the receiving host.
#[cfg(feature = "cli")]
pub fn local_namespace() -> Result<String, PackageError> {
    #[cfg(unix)]
    let host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    #[cfg(not(unix))]
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    host_namespace(&host)
}

#[cfg(any(test, feature = "cli"))]
fn host_namespace(host: &str) -> Result<String, PackageError> {
    let short = host
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let name = short.replace('_', "-");
    let name = name.trim_matches('-');
    if !identifier(name) {
        return Err(invalid("no usable short hostname, specify --namespace"));
    }
    Ok(match name {
        "aegyce" | "system" => format!("local-{name}"),
        _ => name.to_owned(),
    })
}

/// Options controlling `agt init` source directory scaffolding.
#[derive(Clone, Debug)]
pub struct InitOptions {
    pub name: String,
    pub namespace: String,
    pub display_name: Option<String>,
    pub kind: AgentKind,
    pub python_minor: String,
}

/// Scaffolds a clean, spec-compliant `.agt` source directory ready to pack immediately.
pub fn scaffold_package(dir: &Path, options: &InitOptions) -> Result<Vec<String>, PackageError> {
    if !identifier(&options.name) {
        return Err(invalid(
            "invalid --name (expected lowercase ASCII letters, digits, and hyphens)",
        ));
    }
    if !identifier(&options.namespace) || options.namespace == "system" {
        return Err(invalid(
            "invalid --namespace (expected lowercase ASCII letters, digits, and hyphens; `system` is reserved)",
        ));
    }
    if !python_version(&options.python_minor) {
        return Err(invalid(
            "invalid --python minor version (expected one of: 3.11, 3.12, 3.13, 3.14)",
        ));
    }
    let display_name = options
        .display_name
        .clone()
        .unwrap_or_else(|| title_case(&options.name));
    if !crate::guard::valid_display_name(&display_name) {
        return Err(invalid("invalid --display-name"));
    }

    prepare_empty_dir(dir)?;

    let files: Vec<(&str, String)> = vec![
        ("agent.toml", render_agent_toml(options, &display_name)),
        ("rules/AGENT.md", render_agent_rules(&display_name)),
        (
            "skills/starter/SKILL.md",
            render_starter_skill(&display_name),
        ),
        (
            "knowledge/index.toml",
            render_knowledge_index(&display_name),
        ),
        (
            "knowledge/overview.md",
            render_knowledge_overview(&display_name),
        ),
        ("memory/schema.toml", render_memory_schema()),
        ("assets/icon.svg", render_icon_svg(&display_name)),
        ("README.md", render_readme(options, &display_name)),
        ("LICENSE", CC_BY_NC_4_0_LICENSE.to_owned()),
        (
            "COMMERCIAL-LICENSE.md",
            render_commercial_license(&options.namespace, &options.name),
        ),
    ];

    let mut created = Vec::with_capacity(files.len());
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::File::create_new(&full)?;
        file.write_all(content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.sync_all()?;
        created.push(rel.to_owned());
    }
    Ok(created)
}

fn prepare_empty_dir(dir: &Path) -> Result<(), PackageError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(invalid("target directory must not be a symlink"));
            }
            if !meta.is_dir() {
                return Err(invalid("target path exists and is not a directory"));
            }
            if fs::read_dir(dir)?.next().is_some() {
                return Err(invalid(format!(
                    "target directory is not empty: {}",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn title_case(slug: &str) -> String {
    slug.split('-')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn toml_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn render_agent_toml(options: &InitOptions, display_name: &str) -> String {
    let summary = format!("{display_name} agent package.");
    format!(
        r#"schema_version = "aegyce-agent/1"
agent_id = {agent_id}
version = "1.0"
display_name = {display_name}
summary = {summary}
icon = "assets/icon.svg"
kind = {kind}
knowledge = "knowledge/index.toml"
memory = "memory/schema.toml"
skills = ["starter"]

[source]
namespace = {namespace}
name = {name}
architecture = "{ARCHITECTURE}"

[routing]
domains = [{name}]
intents = [{intent}]
keywords = [{name}]
scope = [{name}]
excludes = []

[rules]
entry = "rules/AGENT.md"

[runtime.python]
version = {python}

[permissions]
capabilities = ["knowledge.read", "memory.read"]
"#,
        agent_id = toml_quote(&options.name),
        display_name = toml_quote(display_name),
        summary = toml_quote(&summary),
        kind = toml_quote(options.kind.as_str()),
        namespace = toml_quote(&options.namespace),
        name = toml_quote(&options.name),
        intent = toml_quote(&format!("{}-workflow", options.name)),
        python = toml_quote(&options.python_minor),
    )
}

fn render_agent_rules(display_name: &str) -> String {
    format!(
        r#"# {display_name} Operating Rules

## Purpose

Define the core responsibilities, inputs, and deliverables of {display_name}.

## Guidelines

- Validate inputs and preconditions before proposing or applying changes.
- Keep outputs structured, reproducible, and concise.
- Respect declared permissions and workspace boundaries.
"#
    )
}

fn render_starter_skill(display_name: &str) -> String {
    format!(
        r#"---
name: starter
description: Starter workflow skill for {display_name}.
---

# Starter Skill

Use this skill as the starting point for {display_name} workflows.

## Steps

1. Inspect the incoming task context and required inputs.
2. Consult bundled reference notes in `knowledge/overview.md`.
3. Produce a clear, verifiable output matching the user's goal.
"#
    )
}

fn render_knowledge_index(display_name: &str) -> String {
    let title = format!("{display_name} Overview");
    let summary = format!("Reference notes and conventions for {display_name}.");
    format!(
        r#"[[entries]]
id = "overview"
path = "knowledge/overview.md"
title = {title}
summary = {summary}
tags = ["overview"]
"#,
        title = toml_quote(&title),
        summary = toml_quote(&summary),
    )
}

fn render_knowledge_overview(display_name: &str) -> String {
    format!(
        r#"# {display_name} Overview

Place domain reference material, checklists, and structured guides in `knowledge/`
and register each document in `knowledge/index.toml`.
"#
    )
}

fn render_memory_schema() -> String {
    r#"schema_version = "aegyce-memory/1"
shared = false

[[fields]]
name = "task_summary"
field_type = "string"
is_required = true
description = "Concise summary of the completed task."
"#
    .to_owned()
}

fn render_icon_svg(display_name: &str) -> String {
    let safe_title = display_name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="{safe_title}">
  <rect x="6" y="6" width="52" height="52" rx="12" fill="#1C1917" stroke="#8C2F39" stroke-width="3"/>
  <polygon points="32,16 48,44 16,44" fill="none" stroke="#F5F2EB" stroke-width="3.5" stroke-linejoin="round"/>
  <circle cx="32" cy="36" r="4" fill="#8C2F39"/>
</svg>
"##
    )
}

fn render_readme(options: &InitOptions, display_name: &str) -> String {
    format!(
        r#"# {display_name}

`{namespace}/{name}` is an Aegyce `.agt` agent package (`schema_version = "aegyce-agent/1"`, version `1.0`, kind `{kind}`).

## Package Layout

- `agent.toml` — Primary descriptor, source metadata, routing, rules, Python `{python}` runtime, and permissions.
- `rules/AGENT.md` — Base agent operating instructions.
- `skills/starter/SKILL.md` — Modular skill instructions.
- `knowledge/index.toml` — Bundled reference knowledge index.
- `memory/schema.toml` — Structured memory schema (`aegyce-memory/1`).
- `assets/icon.svg` — Package icon.

## Build & Verify

```bash
agt pack . --output {name}-1.0.agt
agt inspect {name}-1.0.agt
agt verify {name}-1.0.agt
```

## License

Licensed under [CC BY-NC 4.0](LICENSE). Commercial use requires separate written permission; see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
"#,
        namespace = options.namespace,
        name = options.name,
        kind = options.kind.as_str(),
        python = options.python_minor,
    )
}

fn render_commercial_license(namespace: &str, name: &str) -> String {
    format!(
        r#"# Commercial Licensing

This package (`{namespace}/{name}`) is licensed under the Creative Commons Attribution-NonCommercial 4.0 International license ([LICENSE](LICENSE)).

Commercial use requires a separate written license from the copyright holder, except where applicable law permits the use without permission. This notice does not modify the terms of CC BY-NC 4.0.
"#
    )
}

#[cfg(test)]
mod hostname_tests {
    use super::host_namespace;

    #[test]
    fn short_hostnames_drop_domains_and_cannot_claim_reserved_names() {
        assert_eq!(host_namespace("Desk_07.lab.example").unwrap(), "desk-07");
        assert_eq!(host_namespace("Aegyce.local").unwrap(), "local-aegyce");
        assert_eq!(host_namespace("SYSTEM").unwrap(), "local-system");
        assert!(host_namespace("../bad").is_err());
        assert!(host_namespace("").is_err());
    }
}
