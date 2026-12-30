use agt::{
    archive::{Archive, assemble_unsigned, manifest_for},
    digest, guard,
    spec::{ARCHITECTURE, DESCRIPTOR_PB, Mode, Source, is_sha256_hex},
    zip::AgtReader,
};
use std::{collections::BTreeMap, io::Cursor};

fn full_toml_files(hook_script: &str) -> guard::Files {
    BTreeMap::from([
        (
            "agent.toml".into(),
            (
                Mode::Read,
                br#"schema_version = "aegyce-agent/1"
agent_id = "doc-agent"
version = "1.0"
display_name = "Doc Agent"
summary = "Document workflow agent"
icon = "assets/icon.svg"
kind = "domain"
knowledge = "knowledge/index.toml"
memory = "memory/schema.toml"
mcp = "mcp/mcp.toml"
skills = ["draft"]

[source]
namespace = "aegyce"
name = "doc-agent"

[routing]
domains = ["docs"]
scope = ["drafting"]
excludes = ["shell"]

[rules]
entry = "rules/AGENT.md"

[[hooks]]
id = "pre-check"
phase = "pre_task"
script = "hooks/check.py"
interpreter = "python3.12"
on_failure = "warn"

[runtime.python]
version = "3.12"
packages = ["pydantic==2.10.0", "attrs==24.2.0"]
index_url = "https://pypi.tuna.tsinghua.edu.cn/simple"

[permissions]
capabilities = ["doc.write", "doc.read"]
"#
                .to_vec(),
            ),
        ),
        ("LICENSE".into(), (Mode::Read, b"CC-BY-NC-4.0".to_vec())),
        ("README.md".into(), (Mode::Read, b"# Doc Agent".to_vec())),
        ("assets/icon.svg".into(), (Mode::Read, b"<svg/>".to_vec())),
        (
            "rules/AGENT.md".into(),
            (Mode::Read, b"Follow drafting standards.".to_vec()),
        ),
        (
            "skills/draft/SKILL.md".into(),
            (Mode::Read, b"Draft cleanly.".to_vec()),
        ),
        (
            "hooks/check.py".into(),
            (Mode::Execute, hook_script.as_bytes().to_vec()),
        ),
        (
            "knowledge/index.toml".into(),
            (
                Mode::Read,
                br#"[[entries]]
id = "z-second"
path = "knowledge/b.md"
title = "Second"
tags = ["b", "a"]

[[entries]]
id = "a-first"
path = "knowledge/a.md"
title = "First"
tags = ["x"]
"#
                .to_vec(),
            ),
        ),
        ("knowledge/a.md".into(), (Mode::Read, b"Alpha".to_vec())),
        ("knowledge/b.md".into(), (Mode::Read, b"Beta".to_vec())),
        (
            "memory/schema.toml".into(),
            (
                Mode::Read,
                br#"schema_version = "aegyce-memory/1"
shared = true

[[fields]]
name = "zeta"
field_type = "string"
is_required = false

[[fields]]
name = "alpha"
field_type = "string"
is_required = true
description = "Primary key"
"#
                .to_vec(),
            ),
        ),
        (
            "memory/shared/tip.toml".into(),
            (
                Mode::Read,
                br#"id = "tip"
category = "style"
content = "Use concise headings."
sanitized = true
tags = ["writing", "concise"]
"#
                .to_vec(),
            ),
        ),
        (
            "mcp/mcp.toml".into(),
            (
                Mode::Read,
                br#"[servers.doc]
transport = "stdio"
command = "python3.12"
script = "mcp/servers/doc.py"
args = ["-I"]

[servers.doc.env]
Z_VAR = "1"
A_VAR = "2"
"#
                .to_vec(),
            ),
        ),
        (
            "mcp/servers/doc.py".into(),
            (Mode::Execute, b"print('mcp')\n".to_vec()),
        ),
        (
            "tools/fmt/tool.toml".into(),
            (
                Mode::Read,
                br#"name = "Formatter"
description = "Format documents"
builder = "python"
sources = ["run.py"]
permissions = ["doc.write", "doc.read"]

[input_schema]
type = "object"
"#
                .to_vec(),
            ),
        ),
        (
            "tools/fmt/run.py".into(),
            (
                Mode::Execute,
                b"#!/usr/bin/env python3.12\nprint('ok')\n".to_vec(),
            ),
        ),
    ])
}

fn source() -> Source {
    Source {
        namespace: "aegyce".into(),
        name: "doc-agent".into(),
        architecture: ARCHITECTURE.into(),
    }
}

#[test]
fn toml_compiles_deterministically_into_store_descriptor_pb() {
    let files = full_toml_files("#!/usr/bin/env python3.12\nprint('hook')\n");
    let manifest = manifest_for(source(), "1.0".into(), &files).unwrap();
    let bytes = assemble_unsigned(&manifest, &files).unwrap();

    let mut reader = AgtReader::open(Cursor::new(&bytes)).unwrap();
    let pb_entry = reader.entries().get(DESCRIPTOR_PB).unwrap();
    assert_eq!(pb_entry.method, 0, "descriptor.pb must use ZIP Store");
    let raw_pb = reader.read_entry(DESCRIPTOR_PB).unwrap().unwrap();
    assert_eq!(digest(&raw_pb), manifest.descriptor_sha256);

    let archive = Archive::parse(&bytes).unwrap();
    let pb = archive.descriptor_pb();
    assert_eq!(pb.schema_version, 1);
    assert_eq!(pb.agent_id, "doc-agent");
    assert_eq!(pb.name, "Doc Agent");
    assert_eq!(pb.kind, "domain");
    assert_eq!(pb.agent_version, "1.0");
    assert_eq!(pb.python_minor, "3.12");
    assert_eq!(
        pb.python_dependencies,
        vec!["attrs==24.2.0", "pydantic==2.10.0"]
    );
    assert_eq!(pb.permissions, vec!["doc.read", "doc.write"]);
    assert_eq!(
        pb.knowledge_entries
            .iter()
            .map(|k| k.entry_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a-first", "z-second"]
    );
    assert_eq!(
        pb.memory_schema
            .as_ref()
            .unwrap()
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        vec!["alpha", "zeta"]
    );
    assert!(pb.memory_schema.as_ref().unwrap().fields[0].is_required);
    assert_eq!(pb.tools.len(), 1);
    assert_eq!(pb.tools[0].tool_id, "fmt");
    assert_eq!(pb.tools[0].input_schema_json, br#"{"type":"object"}"#);
    assert_eq!(pb.mcp_servers.len(), 1);
    assert_eq!(pb.mcp_servers[0].server_id, "doc");
    assert_eq!(pb.hooks.len(), 1);
    assert_eq!(pb.hooks[0].hook_id, "pre-check");
    assert_eq!(pb.shared_memories.len(), 1);
    assert!(is_sha256_hex(&pb.toml_sources_sha256));
}

#[test]
fn hooks_use_the_declared_python_minor_or_the_managed_interpreter() {
    let versions = ["3.11", "3.12", "3.13", "3.14"];
    for version in versions {
        assert!(guard::valid_python_shebang("print(1)", Some(version)));
        for selected in versions {
            for newline in ["\n", "\r\n"] {
                let script = format!("#!/usr/bin/env python{selected}{newline}print(1)");
                assert_eq!(
                    guard::valid_python_shebang(&script, Some(version)),
                    selected == version
                );
            }
        }
    }
    let valid = full_toml_files("print(1)\n");
    manifest_for(source(), "1.0".into(), &valid).unwrap();
    for header in [
        "#!/usr/bin/env python",
        "#!/usr/bin/env python3",
        "#!/usr/bin/python",
        "#!/usr/bin/python3",
        "#!/usr/bin/python3.12",
        "#!/usr/bin/env python3.11",
        "#!/usr/bin/env -S python3 -I",
        "\u{feff}#!/usr/bin/env python3",
    ] {
        let files = full_toml_files(&format!("{header}\nprint(1)\n"));
        assert!(
            manifest_for(source(), "1.0".into(), &files).is_err(),
            "{header}"
        );
    }
}
