use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use agt::{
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
        let src = root.join(format!("src-{name}"));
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

    let domain_unsigned = build_pkg("demo-domain", "aesy", "Demo Domain", AgentKind::Domain);
    let domain_signed = sign_archive(
        &domain_unsigned,
        leaf_aesy_pem.as_bytes(),
        &Zeroizing::new(leaf_aesy_key.as_bytes().to_vec()),
        Some(inter_cert.pem().as_bytes()),
    )
    .unwrap();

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
                "agent_id": "demo-general",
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
                "agent_id": "demo-domain",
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

fn agt_cmd_isolated() -> Command {
    let mut cmd = Command::new(agt_bin());
    cmd.env_remove("AEGYCE_CLI_BIN");
    cmd
}

#[test]
fn mock_catalog_search_install_list_remove_round_trip() {
    let fx = build_fixture();
    let local_dir = fx.root.join("managed");

    // 1. Search all (JSON)
    let out = agt_cmd_isolated()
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

    // 2. Search by kind: and @namespace and free text
    let out = agt_cmd_isolated()
        .args([
            "search",
            "kind:domain",
            "@aesy",
            "compatibility",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["count"], 1);
    assert_eq!(report["agents"][0]["agent_id"], "demo-domain");

    // 3. Search with --kind flag and crisp table output
    let out = agt_cmd_isolated()
        .args([
            "search",
            "--catalog",
            fx.catalog_path.to_str().unwrap(),
            "--kind",
            "general",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("AGENT"));
    assert!(stdout.contains("demo-general"));
    assert!(!stdout.contains("demo-domain"));

    // 4. Dry-run install verifies package without modifying disk
    let out = agt_cmd_isolated()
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
    let out = agt_cmd_isolated()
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
    assert_eq!(installed["version"], "1.0");
    assert_eq!(installed["trust_verified"], true);
    assert_eq!(installed["certified_namespace"], true);
    assert!(
        local_dir
            .join("agents/demo-general/1.0/agent.toml")
            .is_file()
    );
    assert!(local_dir.join("registry.json").is_file());

    let out = agt_cmd_isolated()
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
    let out = agt_cmd_isolated()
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

    let table = agt_cmd_isolated()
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
    assert!(table_text.contains("certified"));

    // 7. Remove demo-general and verify registry + directory cleanup
    let out = agt_cmd_isolated()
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
    assert!(!local_dir.join("agents/demo-general").exists());

    // Removing again fails
    let again = agt_cmd_isolated()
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
    let out = agt_cmd_isolated()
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
fn tampered_sha256_crl_revocation_policy_revocation_and_uncertified_are_rejected() {
    let fx = build_fixture();
    let local_dir = fx.root.join("managed-sec");

    // 1. Tampered SHA-256 rejected
    let out = agt_cmd_isolated()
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
    let out = agt_cmd_isolated()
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
    let out = agt_cmd_isolated()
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

    // 4. Uncertified namespace in marketplace rejected even if --allow-uncertified is passed
    let out = agt_cmd_isolated()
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
            "--allow-uncertified",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not certified"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn local_agt_uncertified_gate_vs_allow_uncertified() {
    let fx = build_fixture();
    let local_dir = fx.root.join("managed-local-agt");

    // 1. Unsigned local .agt rejected without --allow-uncertified
    let out = agt_cmd_isolated()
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
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-uncertified"));

    // 2. Self-signed untrusted local .agt rejected without --allow-uncertified
    let out = agt_cmd_isolated()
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
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-uncertified"));

    // 3. Unsigned local .agt succeeds with --allow-uncertified
    let out = agt_cmd_isolated()
        .args([
            "install",
            fx.unsigned_pkg.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--allow-uncertified",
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
    assert!(local_dir.join("agents/local-dev/1.0/agent.toml").is_file());

    // 4. Signed local .agt verified against explicit --trust-dir succeeds without --allow-uncertified
    let out = agt_cmd_isolated()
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

    // 5. Revoked local .agt against --trust-dir fails even with --allow-uncertified
    let out = agt_cmd_isolated()
        .args([
            "install",
            fx.signed_general_pkg.to_str().unwrap(),
            "--trust-dir",
            fx.revoked_crl_trust_dir.to_str().unwrap(),
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--allow-uncertified",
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

    // 1. Marketplace install hands off to `<aegyce_bin> agent install <abs_temp.agt>` and cleans up temp file
    let out = Command::new(agt_bin())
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

    // 2. Local unsigned .agt passes canonical absolute path directly to aegyce for PAM L2 admission
    fs::write(&log_file, "").unwrap();
    let canonical_unsigned = fs::canonicalize(&fx.unsigned_pkg).unwrap();
    let out = Command::new(agt_bin())
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["install", fx.unsigned_pkg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_text
            .lines()
            .any(|line| line == format!("agent install {}", canonical_unsigned.display())),
        "unexpected mock log: {log_text}"
    );
    assert!(
        fx.unsigned_pkg.is_file(),
        "original local .agt file must not be deleted"
    );

    // 3. agt list and agt list --json delegate to `<aegyce_bin> agent list [--json]`
    fs::write(&log_file, "").unwrap();
    let out1 = Command::new(agt_bin())
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["list"])
        .output()
        .unwrap();
    assert!(out1.status.success());
    let out2 = Command::new(agt_bin())
        .env("AEGYCE_CLI_BIN", &mock_bin)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let log_text = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines, vec!["agent list", "agent list --json"]);

    // 4. agt remove refuses in Aegyce runtime mode and explains OS governance boundary
    let out = Command::new(agt_bin())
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
    for bad in [
        "http://aegyce.com/marketplace/catalog.json",
        "https://user:pass@aegyce.com/marketplace/catalog.json",
        "file:///etc/passwd",
    ] {
        let out = agt_cmd_isolated()
            .args(["search", "--catalog", bad])
            .output()
            .unwrap();
        assert!(!out.status.success(), "must reject catalog {bad}");
    }
}
