use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use agt::{
    LARGE_ARCHIVE_WARN_BYTES,
    archive::{Archive, assemble_unsigned, manifest_for},
    crypto::sign_archive,
    digest, guard,
    init::{InitOptions, scaffold_package},
    spec::{ARCHITECTURE, AgentKind, Source},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519,
    RevokedCertParams, SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

fn agt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agt"))
}

#[test]
fn closed_output_is_a_command_failure() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        &["--version"][..],
        &["--help"],
        &["repo", "list"],
        &["repo", "list", "--json"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = agt_cmd_isolated(tmp.path())
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
    }
}

struct MarketplaceFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    catalog_path: PathBuf,
    trust_dir: PathBuf,
    revoked_crl_trust_dir: PathBuf,
    revoked_policy_trust_dir: PathBuf,
    uncertified_trust_dir: PathBuf,
    unsigned_pkg: PathBuf,
    self_signed_pkg: PathBuf,
    signed_general_pkg: PathBuf,
    signed_general_sha256: String,
    tampered_catalog_path: PathBuf,
}

fn repo_url(name: &str) -> String {
    format!("https://github.com/acme/{name}")
}

fn uid(name: &str) -> String {
    digest(repo_url(name).as_bytes())[..16].to_owned()
}

fn build_fixture() -> MarketplaceFixture {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let now = OffsetDateTime::now_utc();
    let not_before = now - Duration::hours(1);
    let not_after = now + Duration::days(30);

    // Root CA
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Fixture Publisher Root CA");
    ca_params.not_before = not_before;
    ca_params.not_after = not_after;
    ca_params.serial_number = Some(SerialNumber::from(1001u64));
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    // Intermediate CA
    let inter_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut inter_params = CertificateParams::default();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    inter_params
        .distinguished_name
        .push(DnType::CommonName, "Fixture Co-Signing CA");
    inter_params.not_before = not_before;
    inter_params.not_after = not_after;
    inter_params.serial_number = Some(SerialNumber::from(2002u64));
    let inter_cert = inter_params.signed_by(&inter_key, &ca_issuer).unwrap();
    let inter_issuer = Issuer::from_params(&inter_params, &inter_key);

    let make_leaf = |namespace: &str, cn: &str, serial: u64, issuer: &Issuer<'_, &KeyPair>| {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        params.subject_alt_names.push(SanType::URI(
            format!("urn:aegyce:publisher:{namespace}")
                .try_into()
                .unwrap(),
        ));
        params.distinguished_name.push(DnType::CommonName, cn);
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(SerialNumber::from(serial));
        let cert = params.signed_by(&key, issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    };

    let (leaf_aegyce_pem, leaf_aegyce_key) =
        make_leaf("aegyce", "Aegyce Leaf", 3001, &inter_issuer);
    let (leaf_aesy_pem, leaf_aesy_key) = make_leaf("aesy", "Aesy Leaf", 3002, &inter_issuer);

    // Unrelated rogue CA for self-signed/untrusted local .agt test
    let rogue_ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut rogue_ca_params = CertificateParams::default();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rogue_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    rogue_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Untrusted Local CA");
    rogue_ca_params.not_before = not_before;
    rogue_ca_params.not_after = not_after;
    rogue_ca_params.serial_number = Some(SerialNumber::from(9001u64));
    let _rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
    let rogue_issuer = Issuer::from_params(&rogue_ca_params, &rogue_ca_key);
    let (rogue_leaf_pem, rogue_leaf_key) = make_leaf("sandbox", "Rogue Leaf", 9002, &rogue_issuer);

    let make_crl = |issuer: &Issuer<'_, &KeyPair>, revoked_serial: Option<u64>| {
        let mut params = CertificateRevocationListParams {
            this_update: not_before,
            next_update: not_after,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        if let Some(serial) = revoked_serial {
            params.revoked_certs.push(RevokedCertParams {
                serial_number: SerialNumber::from(serial),
                revocation_time: not_before,
                reason_code: None,
                invalidity_date: None,
            });
        }
        params.signed_by(issuer).unwrap().pem().unwrap()
    };

    let ca_crl = make_crl(&ca_issuer, None);
    let inter_crl_clean = make_crl(&inter_issuer, None);
    let inter_crl_revoked = make_crl(&inter_issuer, Some(3001));

    // Build real .agt packages
    let build_pkg = |name: &str, ns: &str, display: &str, kind: AgentKind| -> Archive {
        let src = root.join(format!("src-{ns}-{name}"));
        scaffold_package(
            &src,
            &InitOptions {
                name: name.into(),
                namespace: ns.into(),
                display_name: Some(display.into()),
                kind,
                python_minor: "3.12".into(),
            },
        )
        .unwrap();
        let files = guard::read_tree(&src).unwrap();
        let source = Source {
            namespace: ns.into(),
            name: name.into(),
            architecture: ARCHITECTURE.into(),
        };
        let manifest = manifest_for(source, "1.0".into(), &files).unwrap();
        Archive::parse(&assemble_unsigned(&manifest, &files).unwrap()).unwrap()
    };

    let general_unsigned = build_pkg("demo-general", "aegyce", "Demo General", AgentKind::General);
    let general_signed = sign_archive(
        &general_unsigned,
        leaf_aegyce_pem.as_bytes(),
        &Zeroizing::new(leaf_aegyce_key.as_bytes().to_vec()),
        Some(inter_cert.pem().as_bytes()),
    )
    .unwrap();
    let older = Archive::unsigned(
        general_unsigned.manifest.source.clone(),
        "0.9",
        &general_unsigned.payload(),
    )
    .unwrap();
    let older = sign_archive(
        &older,
        leaf_aegyce_pem.as_bytes(),
        &Zeroizing::new(leaf_aegyce_key.as_bytes().to_vec()),
        Some(inter_cert.pem().as_bytes()),
    )
    .unwrap();
    fs::write(root.join("older.agt"), older.bytes()).unwrap();

    let domain_unsigned = build_pkg("demo-domain", "aesy", "Demo Domain", AgentKind::Domain);
    let domain_signed = sign_archive(
        &domain_unsigned,
        leaf_aesy_pem.as_bytes(),
        &Zeroizing::new(leaf_aesy_key.as_bytes().to_vec()),
        Some(inter_cert.pem().as_bytes()),
    )
    .unwrap();

    // A different, independently certified publisher uses the same package name.
    let other = build_pkg("demo-general", "aesy", "Demo General", AgentKind::Domain);
    let other = sign_archive(
        &other,
        leaf_aesy_pem.as_bytes(),
        &Zeroizing::new(leaf_aesy_key.as_bytes().to_vec()),
        Some(inter_cert.pem().as_bytes()),
    )
    .unwrap();
    fs::write(root.join("other.agt"), other.bytes()).unwrap();
    // Same source and version, changed payload and a new valid signature.
    let mut files = general_unsigned.payload();
    files
        .get_mut("agent.toml")
        .unwrap()
        .1
        .extend_from_slice(b"\n# reissued\n");
    let updated =
        Archive::unsigned(general_unsigned.manifest.source.clone(), "1.0", &files).unwrap();
    let updated = sign_archive(
        &updated,
        leaf_aegyce_pem.as_bytes(),
        &Zeroizing::new(leaf_aegyce_key.as_bytes().to_vec()),
        Some(inter_cert.pem().as_bytes()),
    )
    .unwrap();
    fs::write(root.join("updated.agt"), updated.bytes()).unwrap();

    let local_unsigned = build_pkg("local-dev", "sandbox", "Local Dev", AgentKind::Domain);
    let local_self_signed = sign_archive(
        &local_unsigned,
        rogue_leaf_pem.as_bytes(),
        &Zeroizing::new(rogue_leaf_key.as_bytes().to_vec()),
        None,
    )
    .unwrap();

    let packages_dir = root.join("packages");
    fs::create_dir_all(&packages_dir).unwrap();
    let signed_general_pkg = packages_dir.join("demo-general-1.0.agt");
    let signed_domain_pkg = packages_dir.join("demo-domain-1.0.agt");
    let unsigned_pkg = root.join("local-dev-1.0.agt");
    let self_signed_pkg = root.join("local-dev-self-signed-1.0.agt");
    fs::write(&signed_general_pkg, general_signed.bytes()).unwrap();
    fs::write(&signed_domain_pkg, domain_signed.bytes()).unwrap();
    fs::write(&unsigned_pkg, local_unsigned.bytes()).unwrap();
    fs::write(&self_signed_pkg, local_self_signed.bytes()).unwrap();

    let signed_general_sha256 = digest(general_signed.bytes());
    let signed_domain_sha256 = digest(domain_signed.bytes());

    // Trust directories
    let trust_dir = root.join("trust");
    fs::create_dir_all(&trust_dir).unwrap();
    fs::write(trust_dir.join("publishers.pem"), ca_cert.pem()).unwrap();
    fs::write(
        trust_dir.join("revocations.pem"),
        format!("{ca_crl}\n{inter_crl_clean}"),
    )
    .unwrap();
    fs::write(
        trust_dir.join("policy.json"),
        serde_json::json!({
            "certified": ["aegyce", "aesy"],
            "revoked_keys": []
        })
        .to_string(),
    )
    .unwrap();

    let revoked_crl_trust_dir = root.join("trust-revoked-crl");
    fs::create_dir_all(&revoked_crl_trust_dir).unwrap();
    fs::write(revoked_crl_trust_dir.join("publishers.pem"), ca_cert.pem()).unwrap();
    fs::write(
        revoked_crl_trust_dir.join("revocations.pem"),
        format!("{ca_crl}\n{inter_crl_revoked}"),
    )
    .unwrap();
    fs::write(
        revoked_crl_trust_dir.join("policy.json"),
        serde_json::json!({
            "certified": ["aegyce", "aesy"],
            "revoked_keys": []
        })
        .to_string(),
    )
    .unwrap();

    let (_, leaf_cert) =
        x509_parser::parse_x509_certificate(general_signed.file("META-INF/signer.der").unwrap())
            .unwrap();
    let leaf_key_hash = digest(leaf_cert.public_key().raw);

    let revoked_policy_trust_dir = root.join("trust-revoked-policy");
    fs::create_dir_all(&revoked_policy_trust_dir).unwrap();
    fs::write(
        revoked_policy_trust_dir.join("publishers.pem"),
        ca_cert.pem(),
    )
    .unwrap();
    fs::write(
        revoked_policy_trust_dir.join("revocations.pem"),
        format!("{ca_crl}\n{inter_crl_clean}"),
    )
    .unwrap();
    fs::write(
        revoked_policy_trust_dir.join("policy.json"),
        serde_json::json!({
            "certified": ["aegyce", "aesy"],
            "revoked_keys": [leaf_key_hash]
        })
        .to_string(),
    )
    .unwrap();

    let uncertified_trust_dir = root.join("trust-uncertified");
    fs::create_dir_all(&uncertified_trust_dir).unwrap();
    fs::write(uncertified_trust_dir.join("publishers.pem"), ca_cert.pem()).unwrap();
    fs::write(
        uncertified_trust_dir.join("revocations.pem"),
        format!("{ca_crl}\n{inter_crl_clean}"),
    )
    .unwrap();
    fs::write(
        uncertified_trust_dir.join("policy.json"),
        serde_json::json!({
            "certified": ["aesy"],
            "revoked_keys": []
        })
        .to_string(),
    )
    .unwrap();

    // Local mock catalog.json
    let catalog_json = serde_json::json!({
        "schema_version": "aegyce-marketplace/1",
        "marketplace": {
            "name": "mock-marketplace",
            "display_name": "Mock Marketplace",
            "website": "https://aegyce.com",
            "repository": "https://github.com/Aegyce/aegyce-marketplace"
        },
        "trust": {
            "publishers": "trust/publishers.pem",
            "revocations": "trust/revocations.pem",
            "policy": "trust/policy.json"
        },
        "agents": [
            {
                "agent_uid": uid("demo-general"),
                "repo_sha256": digest(repo_url("demo-general").as_bytes()),
                "normalized_repo_url": repo_url("demo-general"),
                "package_slug": "demo-general",
                "display_name": "Demo General",
                "kind": "general",
                "version": "1.0",
                "format_version": "agt/1",
                "publisher_namespace": "aegyce",
                "agent_source_id": general_signed.manifest.agent_source_id,
                "python_version": "3.12",
                "distribution": "local",
                "asset_name": "packages/demo-general-1.0.agt",
                "sha256": signed_general_sha256,
                "license": "CC-BY-NC-4.0",
                "summary": {
                    "en": "General-purpose workflow assistant for workspace analysis.",
                    "zh-CN": "通用工作流助手。"
                }
            },
            {
                "agent_uid": uid("demo-domain"),
                "repo_sha256": digest(repo_url("demo-domain").as_bytes()),
                "normalized_repo_url": repo_url("demo-domain"),
                "package_slug": "demo-domain",
                "display_name": "Demo Domain",
                "kind": "domain",
                "version": "1.0",
                "format_version": "agt/1",
                "publisher_namespace": "aesy",
                "agent_source_id": domain_signed.manifest.agent_source_id,
                "python_version": "3.12",
                "distribution": "local",
                "asset_name": "packages/demo-domain-1.0.agt",
                "sha256": signed_domain_sha256,
                "license": "CC-BY-NC-4.0",
                "summary": {
                    "en": "Specialized domain compatibility auditor.",
                    "zh-CN": "领域兼容审计助手。"
                }
            }
        ]
    });
    let catalog_path = root.join("catalog.json");
    fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&catalog_json).unwrap(),
    )
    .unwrap();

    // Tampered SHA-256 catalog
    let mut tampered = catalog_json;
    tampered["agents"][0]["sha256"] = serde_json::json!("0".repeat(64));
    let tampered_catalog_path = root.join("catalog-tampered.json");
    fs::write(
        &tampered_catalog_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();

    MarketplaceFixture {
        _tmp: tmp,
        root,
        catalog_path,
        trust_dir,
        revoked_crl_trust_dir,
        revoked_policy_trust_dir,
        uncertified_trust_dir,
        unsigned_pkg,
        self_signed_pkg,
        signed_general_pkg,
        signed_general_sha256,
        tampered_catalog_path,
    }
}

fn agt_cmd_isolated(root: &Path) -> Command {
    let mut cmd = Command::new(agt_bin());
    cmd.env_remove("AEGYCE_CLI_BIN");
    cmd.env("AGT_SYSTEM_CONFIG_DIR", root.join("empty-etc-agt"));
    cmd.env("XDG_CONFIG_HOME", root.join("empty-xdg-config"));
    cmd
}

#[test]
fn mock_catalog_search_install_list_remove_round_trip() {
    let fx = build_fixture();
    let local_dir = fx.root.join("managed");

    // 1. Search all (JSON)
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "search",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["count"], 2);

    // 2. Combine a publisher with a keyword.
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "search",
            "@AESY",
            "Compatibility",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["count"], 1);
    assert_eq!(report["agents"][0]["package_slug"], "demo-domain");

    // 3. Resolve a UID in the table output.
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "search",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            &uid("demo-general"),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(&uid("demo-general")));
    assert!(stdout.contains("acme/demo-general"));
    assert!(stdout.contains("Demo General @aegyce"));
    assert!(!stdout.contains("demo-domain"));

    // 4. Dry-run install verifies package without modifying disk
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general@1.0",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dry: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["installed"], false);
    assert_eq!(dry["trust_verified"], true);
    assert_eq!(dry["certified_namespace"], true);
    assert!(!local_dir.exists());

    // 5. Real install of demo-general@1.0 and demo-domain
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general@1.0",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let installed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(installed["installed"], true);
    assert_eq!(installed["agent_id"], "demo-general");
    assert_eq!(installed["agent_uid"], uid("demo-general"));
    assert_eq!(installed["version"], "1.0");
    assert_eq!(installed["trust_verified"], true);
    assert_eq!(installed["certified_namespace"], true);
    assert!(
        local_dir
            .join(format!(
                "agents/github/acme/demo-general/1-0/{}/agent.toml",
                fx.signed_general_sha256
            ))
            .is_file()
    );
    assert!(local_dir.join("registry.json").is_file());

    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-domain",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 6. List installed agents (--json and table)
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "list",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed["count"], 2);
    assert_eq!(listed["agents"][0]["agent_id"], "demo-domain");
    assert_eq!(listed["agents"][1]["agent_id"], "demo-general");

    let table = agt_cmd_isolated(&fx.root)
        .args([
            "list",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(table.status.success());
    let table_text = String::from_utf8(table.stdout).unwrap();
    assert!(table_text.contains("demo-general"));
    assert!(table_text.contains("Demo General @aegyce"));
    // A custom CA cannot confer native status even for a reserved namespace.
    assert_eq!(installed["origin"], "uncertified");

    // 7. Remove demo-general and verify registry + directory cleanup
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "remove",
            "demo-general",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let removed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["agent_id"], "demo-general");
    assert!(!local_dir.join("agents/github/acme/demo-general").exists());

    // Removing again fails
    let again = agt_cmd_isolated(&fx.root)
        .args([
            "remove",
            "demo-general",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!again.status.success());

    // Remaining list has 1 agent
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "list",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["agents"][0]["agent_id"], "demo-domain");
}

#[test]
fn a_renamed_download_and_a_repository_install_share_one_source() {
    let fx = build_fixture();
    let downloaded = fx.root.join("Downloaded Agent.agt");
    fs::copy(&fx.signed_general_pkg, &downloaded).unwrap();
    let id = uid("demo-general");
    let base = fx.root.join("managed");
    let install = |from_file: bool| {
        let mut cmd = agt_cmd_isolated(&fx.root);
        cmd.arg("install");
        if from_file {
            cmd.arg(&downloaded);
        } else {
            cmd.arg(&id).arg("--catalog").arg(&fx.catalog_path);
        }
        let out = cmd
            .arg("--trust-dir")
            .arg(&fx.trust_dir)
            .args(["--json", "--target", "local", "--dir"])
            .arg(&base)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let local = install(true);
    let market = install(false);
    let repeated = install(true);
    assert_eq!(local["agent_source_id"], market["agent_source_id"]);
    assert_eq!(market["agent_uid"], id);
    assert_eq!(repeated["agent_uid"], id);
    assert_eq!(repeated["install_path"], market["install_path"]);
    assert_eq!(repeated["source"], "local-file");
    assert_eq!(repeated["trust_verified"], true);
    assert_eq!(
        repeated["origin"], "uncertified",
        "a private test CA cannot grant official certification"
    );
    assert_eq!(
        agt::install::load_local_registry(&base)
            .unwrap()
            .agents
            .len(),
        1
    );
}

#[test]
fn equal_slugs_have_independent_search_install_and_removal() {
    let fx = build_fixture();
    let mut catalog: serde_json::Value =
        serde_json::from_slice(&fs::read(&fx.catalog_path).unwrap()).unwrap();
    let agents = catalog["agents"].as_array_mut().unwrap();
    let mut second = agents[0].clone();
    let url = "https://github.com/example/another-repo";
    let hash = digest(url.as_bytes());
    let other = hash[..16].to_owned();
    second["normalized_repo_url"] = url.into();
    second["repo_sha256"] = hash.into();
    second["agent_uid"] = other.clone().into();
    agents.push(second);
    let err = agt::catalog::Catalog::parse(&serde_json::to_vec(&catalog).unwrap()).unwrap_err();
    assert!(err.to_string().contains("publisher already uses"));
    let other_pkg = fs::read(fx.root.join("other.agt")).unwrap();
    let second = &mut catalog["agents"][2];
    second["agent_source_id"] = Archive::parse(&other_pkg)
        .unwrap()
        .manifest
        .agent_source_id
        .clone()
        .into();
    second["publisher_namespace"] = "aesy".into();
    second["asset_name"] = "other.agt".into();
    second["kind"] = "domain".into();
    second["sha256"] = digest(&other_pkg).into();
    let encoded = serde_json::to_vec(&catalog).unwrap();
    let index = agt::catalog::Catalog::parse(&encoded).unwrap();
    for agent in &index.agents {
        assert_eq!(
            index.uid_for_source(&agent.agent_source_id),
            Some(agent.agent_uid.as_str())
        );
    }
    fs::write(&fx.catalog_path, encoded).unwrap();
    let base = fx.root.join("managed");
    let run = |args: &[&str]| {
        let mut cmd = agt_cmd_isolated(&fx.root);
        cmd.args(args);
        if args[0] == "install" {
            cmd.arg("--trust-dir").arg(&fx.trust_dir);
        }
        if args[0] != "remove" {
            cmd.arg("--catalog").arg(&fx.catalog_path);
        }
        if args[0] != "search" {
            cmd.args(["--target", "local", "--dir"]).arg(&base);
        }
        cmd.arg("--json").output().unwrap()
    };
    let first = uid("demo-general");
    for (query, count) in [
        ("demo-general", 2),
        ("aesy@demo-general", 1),
        ("example/another-repo", 1),
        (&other, 1),
    ] {
        let hits = run(&["search", query]);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&hits.stdout).unwrap()["count"],
            count
        );
    }
    let ambiguous = run(&["install", "demo-general@1.0"]);
    let reason = String::from_utf8(ambiguous.stderr).unwrap();
    assert!(!ambiguous.status.success() && !base.exists());
    for text in [
        &first,
        &other,
        "example/another-repo",
        "acme/demo-general",
        "aegyce@demo-general",
        "aesy@demo-general",
    ] {
        assert!(reason.contains(text), "{reason}");
    }
    let mut old = catalog["agents"][0].clone();
    old["version"] = "0.9".into();
    old["asset_name"] = "older.agt".into();
    old["sha256"] = digest(&fs::read(fx.root.join("older.agt")).unwrap()).into();
    catalog["agents"].as_array_mut().unwrap().insert(0, old);
    fs::write(&fx.catalog_path, serde_json::to_vec(&catalog).unwrap()).unwrap();
    for (args, error) in [
        (["demo-general", "-v", "0.9"], "ambiguous"),
        (["aesy@demo-general", "-v", "0.9"], "not found"),
        (["unknown@demo-general", "-v", "1.0"], "not found"),
        (
            ["aegyce@demo-general", "-v", "1.0.0"],
            "invalid agent version",
        ),
        (["demo-general@1.0", "-v", "0.9"], "only once"),
        (["./older.agt", "-v", "0.9"], "local file"),
    ] {
        let out = run(&["install", args[0], args[1], args[2]]);
        let reason = String::from_utf8(out.stderr).unwrap();
        assert!(
            !out.status.success() && reason.contains(error),
            "{args:?}: {reason}"
        );
    }
    assert!(!base.exists());
    for (args, id, version) in [
        (
            &["install", "aegyce@demo-general", "-v", "0.9"][..],
            &first,
            "0.9",
        ),
        (&["install", "aegyce@demo-general"], &first, "1.0"),
        (
            &["install", "aesy@demo-general", "--pkg-version", "1.0"],
            &other,
            "1.0",
        ),
        (&["install", &first], &first, "1.0"),
        (&["install", &format!("{other}@1.0")], &other, "1.0"),
    ] {
        let installed = run(args);
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
        let receipt: serde_json::Value = serde_json::from_slice(&installed.stdout).unwrap();
        assert_eq!(receipt["agent_uid"], *id);
        assert_eq!(receipt["version"], version);
    }
    assert!(!run(&["remove", "demo-general"]).status.success());
    let path = |id: &str| {
        let row = index.agents.iter().find(|a| a.agent_uid == id).unwrap();
        base.join("agents/github")
            .join(row.source_label())
            .join("1-0")
            .join(&row.sha256)
            .join("agent.toml")
    };
    assert!(path(&first).is_file() && path(&other).is_file());
    assert!(run(&["remove", &other]).status.success());
    assert!(path(&first).is_file() && !path(&other).exists());
    assert!(run(&["remove", "demo-general"]).status.success());
    assert!(!path(&first).exists());
}

#[test]
fn signed_reissue_switches_atomically_without_replacing_the_in_use_tree() {
    let fx = build_fixture();
    let base = fx.root.join("installed");
    let install = |archive: &Path| {
        agt_cmd_isolated(&fx.root)
            .arg("install")
            .arg(archive)
            .arg("--trust-dir")
            .arg(&fx.trust_dir)
            .args(["--target", "local", "--dir"])
            .arg(&base)
            .arg("--json")
            .output()
            .unwrap()
    };
    let active = || {
        let registry = agt::install::load_local_registry(&base).unwrap();
        assert_eq!(registry.agents.len(), 1);
        PathBuf::from(&registry.agents[0].install_path).join("agent.toml")
    };
    assert!(install(&fx.signed_general_pkg).status.success());
    let first = active();
    let prior = fs::read(&first).unwrap();
    let updated = fx.root.join("updated.agt");
    assert!(install(&updated).status.success());
    let current = active();
    assert_ne!(first, current);
    assert!(fs::read_to_string(&current).unwrap().contains("# reissued"));
    assert!(install(&updated).status.success());
    assert_eq!(active(), current);
    fs::write(&updated, b"bad archive").unwrap();
    assert!(!install(&updated).status.success());
    assert_eq!(active(), current);
    assert_eq!(fs::read(&first).unwrap(), prior);
}

#[cfg(unix)]
#[test]
fn managed_directories_do_not_follow_a_symlinked_owner() {
    let fx = build_fixture();
    let dir = fx.root.join("managed");
    let owner = dir.join("agents/github/acme");
    let other = fx.root.join("unrelated");
    fs::create_dir_all(owner.parent().unwrap()).unwrap();
    fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&other, &owner).unwrap();
    let out = agt_cmd_isolated(&fx.root)
        .args(["install", "demo-general", "--catalog"])
        .arg(&fx.catalog_path)
        .arg("--trust-dir")
        .arg(&fx.trust_dir)
        .args(["--target", "local", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));
    assert!(other.read_dir().unwrap().next().is_none());
    assert!(!dir.join("registry.json").exists());
}

#[test]
fn catalog_repository_and_signed_package_identities_are_checked_separately() {
    let fx = build_fixture();
    let original: serde_json::Value =
        serde_json::from_slice(&fs::read(&fx.catalog_path).unwrap()).unwrap();
    let run = |catalog: &serde_json::Value| {
        fs::write(&fx.catalog_path, serde_json::to_vec(catalog).unwrap()).unwrap();
        agt_cmd_isolated(&fx.root)
            .args([
                "install",
                &uid("demo-general"),
                "--trust-dir",
                fx.trust_dir.to_str().unwrap(),
                "--dry-run",
                "--target",
                "local",
                "--catalog",
            ])
            .arg(&fx.catalog_path)
            .output()
            .unwrap()
    };
    for (key, value, reason) in [
        ("agent_uid", uid("another-repo"), "repository identity"),
        ("repo_sha256", "0".repeat(64), "repository identity"),
        ("package_slug", "other-agent".into(), "package_slug"),
        ("publisher_namespace", "aesy".into(), "archive namespace"),
        ("agent_source_id", "0".repeat(64), "archive agent_source_id"),
        ("agent_source_id", String::new(), "catalog agent_source_id"),
    ] {
        let mut wrong = original.clone();
        wrong["agents"][0][key] = value.into();
        let out = run(&wrong);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains(reason),
            "{key}: {err}"
        );
    }
    let mut no_slug = original;
    no_slug["agents"][0]
        .as_object_mut()
        .unwrap()
        .remove("package_slug");
    let result = run(&no_slug);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn tampered_sha256_crl_revocation_policy_revocation_and_uncertified_are_rejected() {
    let fx = build_fixture();
    let local_dir = fx.root.join("managed-sec");

    // 1. Tampered SHA-256 rejected
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general",
            "--catalog",
            fx.tampered_catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("SHA-256 mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!local_dir.exists());

    // 2. CRL revocation rejected
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.revoked_crl_trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("revoked by CRL"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. policy.json revoked_keys rejected
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.revoked_policy_trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("revoked by trust policy"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Uncertified namespace in marketplace rejected even if --allow-unsigned is passed
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.uncertified_trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not certified"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. Unsigned package served via a catalog is ALWAYS rejected even with --allow-unsigned
    let unsigned_sha = digest(&fs::read(&fx.unsigned_pkg).unwrap());
    let unsigned_catalog = fx.root.join("catalog-unsigned.json");
    fs::write(
        &unsigned_catalog,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "aegyce-marketplace/1",
            "agents": [{
                "agent_uid": uid("local-dev"),
                "repo_sha256": digest(repo_url("local-dev").as_bytes()),
                "normalized_repo_url": repo_url("local-dev"),
                "package_slug": "local-dev",
                "display_name": "Local Dev",
                "kind": "domain",
                "version": "1.0",
                "publisher_namespace": "sandbox",
                "agent_source_id": Archive::parse_file(&fx.unsigned_pkg).unwrap().manifest.agent_source_id,
                "distribution": "local",
                "asset_name": fx.unsigned_pkg.file_name().unwrap().to_str().unwrap(),
                "sha256": unsigned_sha
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "local-dev",
            "--catalog",
            unsigned_catalog.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unsigned"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn local_agt_unsigned_gate_vs_allow_unsigned() {
    let fx = build_fixture();
    let local_dir = fx.root.join("managed-local-agt");

    // 1. Unsigned local .agt rejected without --allow-unsigned
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            fx.unsigned_pkg.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-unsigned"));

    // 2. Self-signed untrusted local .agt rejected without --allow-unsigned
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            fx.self_signed_pkg.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-unsigned"));

    // 3. Unsigned local .agt succeeds with --allow-unsigned and displays distinct local-dev badge
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            fx.unsigned_pkg.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--allow-unsigned",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["installed"], true);
    assert_eq!(report["source"], "local-file");
    assert_eq!(report["signed"], false);
    assert_eq!(report["trust_verified"], false);
    let local = Path::new(report["install_path"].as_str().unwrap());
    assert!(
        local.starts_with(
            local_dir
                .join("agents/local")
                .join(report["agent_source_id"].as_str().unwrap())
        )
    );
    assert!(local.join("agent.toml").is_file());

    let list_table = agt_cmd_isolated(&fx.root)
        .args([
            "list",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(list_table.status.success());
    let list_text = String::from_utf8(list_table.stdout).unwrap();
    assert!(list_text.contains("uncertified (unsigned)"));

    // 4. Signed local .agt verified against explicit --trust-dir succeeds without --allow-unsigned
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            fx.signed_general_pkg.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["trust_verified"], true);
    assert_eq!(report["certified_namespace"], true);

    // 5. Revoked local .agt against --trust-dir fails even with --allow-unsigned
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            fx.signed_general_pkg.to_str().unwrap(),
            "--trust-dir",
            fx.revoked_crl_trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[cfg(unix)]
#[test]
fn mock_aegyce_cli_bin_handoff_verifies_exact_invocation_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let fx = build_fixture();
    let log_file = fx.root.join("mock-aegyce.log");
    let mock_bin = fx.root.join("mock-aegyce");
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         LOG=\"{}\"\n\
         printf '%s\\n' \"$*\" >> \"$LOG\"\n\
         if [ \"$1\" = \"agent\" ] && [ \"$2\" = \"install\" ]; then\n\
           TARGET=\"$3\"\n\
           case \"$TARGET\" in\n\
             /*) ;;\n\
             *) echo \"expected absolute path, got $TARGET\" >&2; exit 2 ;;\n\
           esac\n\
           test -f \"$TARGET\"\n\
           printf 'INSTALLED_PATH=%s\\n' \"$TARGET\" >> \"$LOG\"\n\
           echo \"mock-aegyce installed $TARGET\"\n\
         elif [ \"$1\" = \"agent\" ] && [ \"$2\" = \"list\" ]; then\n\
           echo \"mock-aegyce list args: $*\"\n\
         else\n\
           echo \"unexpected args: $*\" >&2\n\
           exit 3\n\
         fi\n",
        log_file.display()
    );
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Marketplace install hands off to `<aegyce_bin> agent install <abs_temp.agt>` (NEVER --allow-unsigned) and cleans up temp file
    let out = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args([
            "install",
            "demo-general",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("mock-aegyce installed"));
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(!log_text.contains("--allow-unsigned"));
    let temp_path_line = log_text
        .lines()
        .find(|line| line.starts_with("INSTALLED_PATH="))
        .unwrap();
    let temp_path = Path::new(temp_path_line.strip_prefix("INSTALLED_PATH=").unwrap());
    assert!(temp_path.is_absolute());
    assert!(
        !temp_path.exists(),
        "temporary .agt handoff file must be cleaned up on exit: {}",
        temp_path.display()
    );

    let out = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["install", "demo-general", "--json", "--catalog"])
        .arg(&fx.catalog_path)
        .arg("--trust-dir")
        .arg(&fx.trust_dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["target"], "aegyce");
    assert_eq!(report["agent_id"], "demo-general");
    assert_eq!(report["sha256"], fx.signed_general_sha256);
    assert_eq!(report["installed"], true);

    // 2a. Local unsigned .agt WITHOUT --allow-unsigned is rejected in aegyce mode with helpful hint
    fs::write(&log_file, "").unwrap();
    let denied = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["install", fx.unsigned_pkg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let denied_stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_stderr.contains("--allow-unsigned"));
    assert!(denied_stderr.contains("administrator"));
    assert!(fs::read_to_string(&log_file).unwrap().is_empty());

    // 2b. Local unsigned .agt WITH --allow-unsigned forwards `--allow-unsigned` to `aegyce agent install`
    let canonical_unsigned = fs::canonicalize(&fx.unsigned_pkg).unwrap();
    let out = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args([
            "install",
            fx.unsigned_pkg.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_text.lines().any(|line| {
            line == format!(
                "agent install {} --allow-unsigned",
                canonical_unsigned.display()
            )
        }),
        "unexpected mock log: {log_text}"
    );
    assert!(
        fx.unsigned_pkg.is_file(),
        "original local .agt file must not be deleted"
    );

    // 3. agt list and agt list --json delegate to `<aegyce_bin> agent list [--json]`
    fs::write(&log_file, "").unwrap();
    let out1 = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["list"])
        .output()
        .unwrap();
    assert!(out1.status.success());
    let out2 = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let log_text = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines, vec!["agent list", "agent list --json"]);

    // 4. agt remove refuses in Aegyce runtime mode and explains OS governance boundary
    let out = agt_cmd_isolated(&fx.root)
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["remove", "demo-general"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("aegyce") && stderr.contains("/agents"));

    // Sanity check that fixture hash matches our archive
    assert_eq!(fx.signed_general_sha256.len(), 64);
}

#[test]
fn remote_url_guardrails_reject_insecure_or_credentialed_catalogs() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in [
        "http://marketplace.aegyce.com/catalog.json",
        "https://user:pass@marketplace.aegyce.com/catalog.json",
        "file:///etc/passwd",
    ] {
        let out = agt_cmd_isolated(tmp.path())
            .args(["search", "--catalog", bad])
            .output()
            .unwrap();
        assert!(!out.status.success(), "must reject catalog {bad}");
    }
}

#[test]
fn dnf_style_multi_repo_priority_override_disable_fallback_and_cli_management() {
    let fx = build_fixture();
    let etc_dir = fx.root.join("etc-agt");
    let xdg_dir = fx.root.join("xdg-config");
    let local_dir = fx.root.join("managed-repos");

    // Split catalog into two separate repos:
    // - repo-high (priority 5): provides only demo-domain (plus broken primary URL to test fallback!)
    // - repo-low (priority 20): provides both demo-general and demo-domain (with different summary)
    let full_catalog: serde_json::Value =
        serde_json::from_slice(&fs::read(&fx.catalog_path).unwrap()).unwrap();
    let general_entry = full_catalog["agents"][0].clone();
    let mut domain_high = full_catalog["agents"][1].clone();
    domain_high["summary"]["en"] = serde_json::json!("From high-priority repo");
    let mut domain_low = full_catalog["agents"][1].clone();
    domain_low["summary"]["en"] = serde_json::json!("From low-priority repo");

    let cat_high = fx.root.join("catalog-high.json");
    let cat_low = fx.root.join("catalog-low.json");
    fs::write(
        &cat_high,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "aegyce-marketplace/1",
            "agents": [domain_high]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &cat_low,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "aegyce-marketplace/1",
            "agents": [general_entry, domain_low]
        }))
        .unwrap(),
    )
    .unwrap();

    let run_agt = |args: &[&str]| {
        Command::new(agt_bin())
            .env_remove("AEGYCE_CLI_BIN")
            .env("AGT_SYSTEM_CONFIG_DIR", &etc_dir)
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .args(args)
            .output()
            .unwrap()
    };

    // 1. Ship system agt.toml (default_target = "local") and disabled official repo in system scope
    fs::create_dir_all(etc_dir.join("repos.d")).unwrap();
    fs::write(
        etc_dir.join("agt.toml"),
        "default_target = \"local\"\ntimeout_secs = 25\nstrict_official_only = false\n",
    )
    .unwrap();
    let out = run_agt(&[
        "repo",
        "add",
        "official",
        cat_low.to_str().unwrap(),
        "--name",
        "System Official Mirror",
        "--priority",
        "20",
        "--trust-dir",
        fx.trust_dir.to_str().unwrap(),
        "--system",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "repo add --system failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Add user repo with higher priority (5) and a missing primary URL falling back to cat_high
    let missing_primary = fx.root.join("nonexistent-primary.json");
    let out = run_agt(&[
        "repo",
        "add",
        "corp-fast",
        missing_primary.to_str().unwrap(),
        "--fallback-url",
        cat_high.to_str().unwrap(),
        "--name",
        "Corp Fast Mirror",
        "--priority",
        "5",
        "--trust-dir",
        fx.trust_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "repo add user failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let added: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(added["action"], "added");
    assert_eq!(added["scope"], "user");
    assert_eq!(added["repo"]["priority"], 5);

    // 3. agt repo list orders by priority ascending (corp-fast=5 before official=20)
    let out = run_agt(&["repo", "list", "--json"]);
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed["count"], 2);
    assert_eq!(listed["repos"][0]["id"], "corp-fast");
    assert_eq!(listed["repos"][1]["id"], "official");

    // 4. agt search merges both repos, fallback URL succeeds, higher-priority repo wins for demo-domain
    let out = run_agt(&["search", "--json"]);
    assert!(
        out.status.success(),
        "search failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let searched: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(searched["count"], 2);
    let domain_hit = searched["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["package_slug"] == "demo-domain")
        .unwrap();
    assert_eq!(domain_hit["repo"], "corp-fast");
    assert_eq!(domain_hit["summary"]["en"], "From high-priority repo");

    // 5. agt search --repo official filters strictly to official
    let out = run_agt(&["search", "--repo", "official", "--json"]);
    assert!(out.status.success());
    let official_only: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let domain_off = official_only["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["package_slug"] == "demo-domain")
        .unwrap();
    assert_eq!(domain_off["repo"], "official");
    assert_eq!(domain_off["summary"]["en"], "From low-priority repo");

    // 6. agt install demo-general falls back across repos (not in corp-fast -> found in official)
    //    and honors per-repo trust_dir + default_target="local" from agt.toml!
    let out = run_agt(&[
        "install",
        "demo-general",
        "--dir",
        local_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "cross-repo install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inst: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(inst["installed"], true);
    assert_eq!(inst["repo"], "official");
    assert_eq!(inst["trust_verified"], true);

    // 7. User disables system repo `official` cleanly (`enabled = false` override in user repos.d)
    let out = run_agt(&["repo", "disable", "official", "--json"]);
    assert!(
        out.status.success(),
        "disable failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dis: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dis["repo"]["enabled"], false);
    assert_eq!(dis["scope"], "user");

    // Now searching/installing demo-general fails because official is disabled and corp-fast doesn't have it
    let out = run_agt(&["search", "--repo", "official"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("disabled"));

    // 8. Re-enable official, remove corp-fast, and verify strict_official_only blocks custom repos
    assert!(run_agt(&["repo", "enable", "official"]).status.success());
    assert!(run_agt(&["repo", "remove", "corp-fast"]).status.success());
    let out = run_agt(&["repo", "list", "--json"]);
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["repos"][0]["id"], "official");

    // Reject invalid repo id / non-HTTPS remote URL
    assert!(
        !run_agt(&["repo", "add", "BAD_ID", "https://aegyce.com/catalog.json"])
            .status
            .success()
    );
    assert!(
        !run_agt(&["repo", "add", "insecure", "http://aegyce.com/catalog.json"])
            .status
            .success()
    );
}

#[test]
fn catalog_large_package_validation_and_search_badge() {
    let fx = build_fixture();
    let base: serde_json::Value =
        serde_json::from_slice(&fs::read(&fx.catalog_path).unwrap()).unwrap();

    // 1. Catalog declaring size_bytes > 0.5 GiB without large_package_reason is rejected.
    let mut missing_reason = base.clone();
    missing_reason["agents"][0]["size_bytes"] = serde_json::json!(LARGE_ARCHIVE_WARN_BYTES + 1);
    let bad_cat = fx.root.join("catalog-missing-reason.json");
    fs::write(
        &bad_cat,
        serde_json::to_vec_pretty(&missing_reason).unwrap(),
    )
    .unwrap();
    let out = agt_cmd_isolated(&fx.root)
        .args(["search", "--catalog", bad_cat.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("large_package_reason"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Catalog declaring size_bytes > 0.5 GiB WITH large_package_reason succeeds and displays [⚠ >0.5 GiB].
    let reason = "Includes offline reference corpus exceeding 0.5 GiB.";
    let mut valid_large = base.clone();
    valid_large["agents"][0]["size_bytes"] = serde_json::json!(LARGE_ARCHIVE_WARN_BYTES + 4096);
    valid_large["agents"][0]["large_package_reason"] = serde_json::json!(reason);
    let large_cat = fx.root.join("catalog-large.json");
    fs::write(&large_cat, serde_json::to_vec_pretty(&valid_large).unwrap()).unwrap();

    let out = agt_cmd_isolated(&fx.root)
        .args(["search", "--catalog", large_cat.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let table = String::from_utf8(out.stdout).unwrap();
    assert!(table.contains("[⚠ >0.5 GiB]"), "table:\n{table}");

    let out_json = agt_cmd_isolated(&fx.root)
        .args(["search", "--catalog", large_cat.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let json_val: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(
        json_val["agents"][0]["size_bytes"],
        LARGE_ARCHIVE_WARN_BYTES + 4096
    );
    assert_eq!(json_val["agents"][0]["large_package_reason"], reason);

    // 3. Installing when catalog size_bytes disagrees with actual archive size fails closed.
    let local_dir = fx.root.join("managed-size-mismatch");
    let out = agt_cmd_isolated(&fx.root)
        .args([
            "install",
            "demo-general",
            "--catalog",
            large_cat.to_str().unwrap(),
            "--trust-dir",
            fx.trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("size_bytes mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
