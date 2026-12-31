use std::{
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::Command,
};

use agt::{
    LARGE_ARCHIVE_WARN_BYTES,
    archive::{
        Archive, CACHE_BYTES, archive_cache_contains, archive_cache_used_bytes, assemble_unsigned,
        manifest_for,
    },
    crypto::{
        TrustStore, sign_archive, verify_archive_file, verify_archive_signature,
        verify_archive_signature_at,
    },
    digest, guard,
    init::{InitOptions, scaffold_package},
    spec::{ARCHITECTURE, AgentKind, DESCRIPTOR_PB, MANIFEST, Mode, Source, parse_version},
    zip::{self, AgtReader},
};
use flate2::{Compression, write::DeflateEncoder};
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

struct TestPki {
    issuer: Issuer<'static, KeyPair>,
    direct_profile: CertificateParams,
    ca_pem: String,
    inter_pem: String,
    leaf_pem: String,
    leaf_key_pem: String,
    leaf_direct_pem: String,
    leaf_direct_key_pem: String,
    ca_crl_pem: String,
    ca_crl_revoking_direct_pem: String,
    inter_crl_pem: String,
    inter_crl_revoking_leaf_pem: String,
}

fn build_test_pki(namespace: &str) -> TestPki {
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
        .push(DnType::CommonName, "Test Publisher Root CA");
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
        .push(DnType::CommonName, "Test Publisher Intermediate CA");
    inter_params.not_before = not_before;
    inter_params.not_after = not_after;
    inter_params.serial_number = Some(SerialNumber::from(2002u64));
    let inter_cert = inter_params.signed_by(&inter_key, &ca_issuer).unwrap();
    let inter_issuer = Issuer::from_params(&inter_params, &inter_key);

    let san_uri = format!("urn:aegyce:publisher:{namespace}");

    // Leaf signed by Intermediate CA
    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    leaf_params
        .subject_alt_names
        .push(SanType::URI(san_uri.clone().try_into().unwrap()));
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "Test Chained Leaf Signer");
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_after;
    leaf_params.serial_number = Some(SerialNumber::from(3003u64));
    let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

    // Direct Leaf signed by Root CA
    let direct_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut direct_params = CertificateParams::default();
    direct_params.is_ca = IsCa::NoCa;
    direct_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    direct_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    direct_params
        .subject_alt_names
        .push(SanType::URI(san_uri.try_into().unwrap()));
    direct_params
        .distinguished_name
        .push(DnType::CommonName, "Test Direct Leaf Signer");
    direct_params.not_before = not_before;
    direct_params.not_after = not_after;
    direct_params.serial_number = Some(SerialNumber::from(4004u64));
    let direct_cert = direct_params.signed_by(&direct_key, &ca_issuer).unwrap();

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

    TestPki {
        ca_pem: ca_cert.pem(),
        inter_pem: inter_cert.pem(),
        leaf_pem: leaf_cert.pem(),
        leaf_key_pem: leaf_key.serialize_pem(),
        leaf_direct_pem: direct_cert.pem(),
        leaf_direct_key_pem: direct_key.serialize_pem(),
        ca_crl_pem: make_crl(&ca_issuer, None),
        ca_crl_revoking_direct_pem: make_crl(&ca_issuer, Some(4004)),
        inter_crl_pem: make_crl(&inter_issuer, None),
        inter_crl_revoking_leaf_pem: make_crl(&inter_issuer, Some(3003)),
        direct_profile: direct_params,
        issuer: Issuer::new(ca_params, ca_key),
    }
}

#[test]
fn cli_version_is_strict_two_part_1_0() {
    let output = Command::new(agt_bin()).arg("--version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "agt 1.0");
}

#[test]
fn local_init_records_the_creating_host_once_in_the_signed_source_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("project");
    let init = Command::new(agt_bin())
        .arg("init")
        .arg(&dir)
        .args(["--name", "desk-tool"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let host = agt::init::local_namespace().unwrap();
    let archive = Archive::pack(&dir, None).unwrap();
    assert_eq!(archive.manifest.source.namespace, host);
    assert_eq!(archive.descriptor_pb().source_namespace, host);
    let moved = tmp.path().join("moved");
    fs::rename(dir, &moved).unwrap();
    let rebuilt = Archive::pack(&moved, None).unwrap();
    assert_eq!(
        archive.manifest.agent_source_id,
        rebuilt.manifest.agent_source_id
    );
    assert_eq!(archive.bytes(), rebuilt.bytes());
}

#[test]
fn full_cli_round_trip_init_pack_sign_verify_inspect_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("demo-src");
    let pkg_unsigned = tmp.path().join("demo-1.0.agt");
    let pkg_signed = tmp.path().join("demo-1.0-signed.agt");
    let pkg_chained = tmp.path().join("demo-1.0-chained.agt");
    let unpacked_dir = tmp.path().join("demo-unpacked");
    let repacked = tmp.path().join("demo-repacked.agt");

    // 1. agt init
    let status = Command::new(agt_bin())
        .args([
            "init",
            src_dir.to_str().unwrap(),
            "--name",
            "demo-agent",
            "--namespace",
            "acme",
            "--display-name",
            "Demo Agent",
            "--kind",
            "domain",
            "--python",
            "3.12",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // 2. agt pack (twice to verify determinism)
    let status = Command::new(agt_bin())
        .args([
            "pack",
            src_dir.to_str().unwrap(),
            "--output",
            pkg_unsigned.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let first_bytes = fs::read(&pkg_unsigned).unwrap();

    let pkg_unsigned_2 = tmp.path().join("demo-1.0-repeat.agt");
    let status = Command::new(agt_bin())
        .args([
            "pack",
            src_dir.to_str().unwrap(),
            "--output",
            pkg_unsigned_2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(first_bytes, fs::read(&pkg_unsigned_2).unwrap());

    // 3. agt verify unsigned (passes without --trust-dir, fails with --trust-dir)
    let out = Command::new(agt_bin())
        .args(["verify", "--json", pkg_unsigned.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["valid"], true);
    assert_eq!(report["signed"], false);
    assert_eq!(report["trust_verified"], false);
    assert_eq!(report["agent_id"], "demo-agent");
    assert_eq!(report["agent_version"], "1.0");
    assert_eq!(report["source_namespace"], "acme");

    // 4. Prepare ephemeral Ed25519 PKI (direct + intermediate chain)
    let pki = build_test_pki("acme");
    let cert_direct = tmp.path().join("direct.pem");
    let key_direct = tmp.path().join("direct.key");
    let cert_leaf = tmp.path().join("leaf.pem");
    let key_leaf = tmp.path().join("leaf.key");
    let chain_pem = tmp.path().join("chain.pem");
    fs::write(&cert_direct, &pki.leaf_direct_pem).unwrap();
    fs::write(&key_direct, &pki.leaf_direct_key_pem).unwrap();
    fs::write(&cert_leaf, &pki.leaf_pem).unwrap();
    fs::write(&key_leaf, &pki.leaf_key_pem).unwrap();
    fs::write(&chain_pem, &pki.inter_pem).unwrap();

    let trust_dir = tmp.path().join("trust");
    fs::create_dir(&trust_dir).unwrap();
    fs::write(trust_dir.join("publishers.pem"), &pki.ca_pem).unwrap();
    fs::write(
        trust_dir.join("revocations.pem"),
        format!("{}\n{}", pki.ca_crl_pem, pki.inter_crl_pem),
    )
    .unwrap();
    fs::write(
        trust_dir.join("policy.json"),
        serde_json::json!({"certified": ["acme"], "revoked_keys": []}).to_string(),
    )
    .unwrap();

    // Unsigned fails against --trust-dir
    let fail_unsigned = Command::new(agt_bin())
        .args([
            "verify",
            "--trust-dir",
            trust_dir.to_str().unwrap(),
            pkg_unsigned.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!fail_unsigned.success());

    // 5. agt sign (direct) & agt sign --chain (intermediate chain)
    for (input, output) in [
        (&pkg_unsigned, &pkg_signed),
        (&pkg_unsigned_2, &pkg_unsigned_2),
    ] {
        let status = Command::new(agt_bin())
            .arg("sign")
            .arg(input)
            .arg("--cert")
            .arg(&cert_direct)
            .arg("--key")
            .arg(&key_direct)
            .arg("--output")
            .arg(output)
            .status()
            .unwrap();
        assert!(status.success());
    }
    assert_eq!(
        fs::read(&pkg_signed).unwrap(),
        fs::read(&pkg_unsigned_2).unwrap()
    );

    let status = Command::new(agt_bin())
        .args([
            "sign",
            pkg_unsigned.to_str().unwrap(),
            "--cert",
            cert_leaf.to_str().unwrap(),
            "--key",
            key_leaf.to_str().unwrap(),
            "--chain",
            chain_pem.to_str().unwrap(),
            "--output",
            pkg_chained.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // 6. agt verify --trust-dir --json on both direct and chained signatures
    for pkg in [&pkg_signed, &pkg_chained] {
        let out = Command::new(agt_bin())
            .args([
                "verify",
                "--json",
                "--trust-dir",
                trust_dir.to_str().unwrap(),
                pkg.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "verify failed for {}: {}",
            pkg.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["valid"], true);
        assert_eq!(report["signed"], true);
        assert_eq!(report["trust_verified"], true);
        assert_eq!(report["certified_namespace"], true);
    }

    // 7. agt inspect --json
    let out = Command::new(agt_bin())
        .args(["inspect", "--json", pkg_chained.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let inspect: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(inspect["agent_id"], "demo-agent");
    assert_eq!(inspect["name"], "Demo Agent");
    assert_eq!(inspect["kind"], "domain");
    assert_eq!(inspect["agent_version"], "1.0");
    assert_eq!(inspect["python_minor"], "3.12");
    assert_eq!(inspect["skills"], serde_json::json!(["starter"]));
    assert_eq!(inspect["signature_status"], "signed");

    // 8. agt unpack --verify-trust-dir -> re-pack produces identical unsigned archive
    let status = Command::new(agt_bin())
        .args([
            "unpack",
            pkg_chained.to_str().unwrap(),
            "--output",
            unpacked_dir.to_str().unwrap(),
            "--verify-trust-dir",
            trust_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!unpacked_dir.join("META-INF").exists());
    assert!(unpacked_dir.join("agent.toml").is_file());

    // Unpacking into a non-empty directory must fail
    let fail_overwrite = Command::new(agt_bin())
        .args([
            "unpack",
            pkg_chained.to_str().unwrap(),
            "--output",
            unpacked_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!fail_overwrite.success());

    let status = Command::new(agt_bin())
        .args([
            "pack",
            unpacked_dir.to_str().unwrap(),
            "--output",
            repacked.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(first_bytes, fs::read(&repacked).unwrap());

    // 9. OpenSSL interoperability check when OpenSSL 3.2+ is available on the host
    // (OpenSSL 3.0/3.1 reject SHA-512 in eddsa_digest_signverify_init for CMS signedAttrs).
    if cfg!(target_os = "linux") && openssl_supports_ed25519_cms() {
        let archive = Archive::parse(&fs::read(&pkg_signed).unwrap()).unwrap();
        let ossl_dir = tempfile::tempdir().unwrap();
        let digest_bytes = sha2::Sha256::digest(archive.manifest.canonical().unwrap());
        fs::write(ossl_dir.path().join("digest"), digest_bytes).unwrap();
        fs::write(
            ossl_dir.path().join("signature.cms"),
            archive.file("META-INF/signature.cms").unwrap(),
        )
        .unwrap();
        fs::write(ossl_dir.path().join("signer.pem"), &pki.leaf_direct_pem).unwrap();
        let status = Command::new("/usr/bin/openssl")
            .current_dir(ossl_dir.path())
            .args([
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                "signature.cms",
                "-content",
                "digest",
                "-nointern",
                "-certfile",
                "signer.pem",
                "-noverify",
                "-out",
                "verified",
            ])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "OpenSSL cms -verify must accept pure-Rust agt sign output"
        );
        assert_eq!(
            fs::read(ossl_dir.path().join("verified")).unwrap(),
            digest_bytes.as_slice()
        );
    }
}

fn openssl_supports_ed25519_cms() -> bool {
    if !Path::new("/usr/bin/openssl").is_file() {
        return false;
    }
    let Ok(output) = Command::new("/usr/bin/openssl").arg("version").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(ver) = text.split_whitespace().nth(1) else {
        return false;
    };
    let mut parts = ver.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor) >= (3, 2)
}

use sha2::Digest;

#[test]
fn crl_revocation_policy_revocation_and_tamper_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    scaffold_package(
        &src,
        &InitOptions {
            name: "sec-test".into(),
            namespace: "acme".into(),
            display_name: Some("Security Test".into()),
            kind: AgentKind::General,
            python_minor: "3.12".into(),
        },
    )
    .unwrap();
    let files = guard::read_tree(&src).unwrap();
    let source = Source {
        namespace: "acme".into(),
        name: "sec-test".into(),
        architecture: ARCHITECTURE.into(),
    };
    let manifest = manifest_for(source, "1.0".into(), &files).unwrap();
    let unsigned = Archive::parse(&assemble_unsigned(&manifest, &files).unwrap()).unwrap();
    let pki = build_test_pki("acme");

    let signed_direct = sign_archive(
        &unsigned,
        pki.leaf_direct_pem.as_bytes(),
        &Zeroizing::new(pki.leaf_direct_key_pem.as_bytes().to_vec()),
        None,
    )
    .unwrap();

    let signed_chained = sign_archive(
        &unsigned,
        pki.leaf_pem.as_bytes(),
        &Zeroizing::new(pki.leaf_key_pem.as_bytes().to_vec()),
        Some(pki.inter_pem.as_bytes()),
    )
    .unwrap();

    // 1. Revoked direct leaf via CA CRL
    let revoked_direct_trust = TrustStore {
        anchors_pem: pki.ca_pem.as_bytes().to_vec(),
        revocations_pem: Some(pki.ca_crl_revoking_direct_pem.as_bytes().to_vec()),
        policy: None,
    };
    assert!(verify_archive_signature(&signed_direct, Some(&revoked_direct_trust)).is_err());

    // 2. Revoked chained leaf via Intermediate CRL
    let revoked_chained_trust = TrustStore {
        anchors_pem: pki.ca_pem.as_bytes().to_vec(),
        revocations_pem: Some(
            format!("{}\n{}", pki.ca_crl_pem, pki.inter_crl_revoking_leaf_pem).into_bytes(),
        ),
        policy: None,
    };
    assert!(verify_archive_signature(&signed_chained, Some(&revoked_chained_trust)).is_err());

    // 3. Revoked signer key via policy.json
    let (_, cert) =
        x509_parser::parse_x509_certificate(signed_direct.file("META-INF/signer.der").unwrap())
            .unwrap();
    let key_hash = digest(cert.public_key().raw);
    let revoked_policy_trust = TrustStore {
        anchors_pem: pki.ca_pem.as_bytes().to_vec(),
        revocations_pem: Some(pki.ca_crl_pem.as_bytes().to_vec()),
        policy: Some(agt::crypto::PublisherPolicy {
            certified: ["acme".into()].into_iter().collect(),
            revoked_keys: [key_hash].into_iter().collect(),
        }),
    };
    assert!(verify_archive_signature(&signed_direct, Some(&revoked_policy_trust)).is_err());

    // 4. Expired verification timestamp fails
    let far_future = OffsetDateTime::now_utc().unix_timestamp() + 365 * 86400;
    assert!(verify_archive_signature_at(&signed_direct, None, far_future).is_err());

    // 5. Tampered CMS signature byte fails
    let mut bad_cms = signed_direct
        .file("META-INF/signature.cms")
        .unwrap()
        .to_vec();
    *bad_cms.last_mut().unwrap() ^= 0x01;
    let tampered = unsigned
        .signed(&bad_cms, signed_direct.file("META-INF/signer.der").unwrap())
        .unwrap();
    assert!(verify_archive_signature(&tampered, None).is_err());

    // Keep the key, issuer, serial and CMS constant. Only the leaf profile changes.
    let trust = TrustStore {
        anchors_pem: pki.ca_pem.as_bytes().to_vec(),
        revocations_pem: Some(pki.ca_crl_pem.as_bytes().to_vec()),
        policy: None,
    };
    verify_archive_signature(&signed_direct, Some(&trust)).unwrap();
    let key = KeyPair::from_pem(&pki.leaf_direct_key_pem).unwrap();
    let cert_path = tmp.path().join("publisher.pem");
    let key_path = tmp.path().join("publisher.key");
    fs::write(&key_path, &pki.leaf_direct_key_pem).unwrap();
    let input = tmp.path().join("unsigned.agt");
    fs::write(&input, unsigned.bytes()).unwrap();
    for issue in ["namespace", "usage", "purpose", "authority"] {
        let mut profile = pki.direct_profile.clone();
        match issue {
            "namespace" => {
                profile.subject_alt_names = vec![SanType::URI(
                    "urn:aegyce:publisher:other".try_into().unwrap(),
                )]
            }
            "usage" => profile.key_usages = vec![KeyUsagePurpose::KeyAgreement],
            "purpose" => profile.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth],
            "authority" => {
                profile.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                profile.key_usages.push(KeyUsagePurpose::KeyCertSign);
            }
            _ => unreachable!(),
        }
        let cert = profile.signed_by(&key, &pki.issuer).unwrap();
        let changed = unsigned
            .signed(
                signed_direct.file("META-INF/signature.cms").unwrap(),
                cert.der(),
            )
            .unwrap();
        for policy in [None, Some(&trust)] {
            assert!(
                verify_archive_signature(&changed, policy).is_err(),
                "accepted invalid {issue}"
            );
        }
        fs::write(&cert_path, cert.pem()).unwrap();
        let result = Command::new(agt_bin())
            .arg("sign")
            .arg(&input)
            .arg("--cert")
            .arg(&cert_path)
            .arg("--key")
            .arg(&key_path)
            .output()
            .unwrap();
        assert!(!result.status.success(), "signed with invalid {issue}");
        assert_eq!(fs::read(&input).unwrap(), unsigned.bytes());
    }
}

#[test]
fn strict_two_part_version_and_security_guards() {
    for valid in [
        "1.0",
        "1.1",
        "0.0",
        "2.10",
        "1.0-incubation",
        "1.0-rc.1",
        "1.0+build.5",
        "1.0-rc.1+build.5",
    ] {
        assert!(parse_version(valid).is_ok(), "should accept {valid}");
    }
    for invalid in [
        "1.0.0",
        "1.0.1",
        "1",
        "01.0",
        "1.00",
        "v1.0",
        "1.0-",
        "1.0+",
        "1.",
        ".0",
        "1.0.0-incubation",
        "1.0-01",
        "",
    ] {
        assert!(parse_version(invalid).is_err(), "should reject {invalid}");
    }

    // Forbidden payloads rejected
    assert!(guard::forbidden_payload(
        "tools/x/bin.so",
        b"\x7fELF\x02\x01\x01\x00"
    ));
    assert!(guard::forbidden_payload(
        "scripts/secret.txt",
        b"-----BEGIN PRIVATE KEY-----\nabc"
    ));
    assert!(!guard::valid_path("hooks/__pycache__/a.pyc"));
    assert!(!guard::valid_path(".venv/bin/python"));
    assert!(!guard::valid_path("../escape.txt"));

    // Deflated descriptor.pb rejected
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    scaffold_package(
        &src,
        &InitOptions {
            name: "zip-test".into(),
            namespace: "acme".into(),
            display_name: None,
            kind: AgentKind::Domain,
            python_minor: "3.12".into(),
        },
    )
    .unwrap();
    let files = guard::read_tree(&src).unwrap();
    let source = Source {
        namespace: "acme".into(),
        name: "zip-test".into(),
        architecture: ARCHITECTURE.into(),
    };
    let manifest = manifest_for(source.clone(), "1.0".into(), &files).unwrap();
    let valid_pb = guard::compile_descriptor_pb(&source, "1.0", &files).unwrap();

    // Tamper descriptor.pb while updating manifest digest -> rejected by recompile equivalence check
    let mut drifted_pb = valid_pb.clone();
    drifted_pb.push(0x00);
    let mut bad_manifest = manifest.clone();
    bad_manifest.descriptor_sha256 = digest(&drifted_pb);
    let canonical = bad_manifest.canonical().unwrap();
    let drifted_zip = zip::write(
        [
            (MANIFEST, Mode::Read, canonical.as_slice()),
            (DESCRIPTOR_PB, Mode::Read, drifted_pb.as_slice()),
        ]
        .into_iter()
        .chain(
            files
                .iter()
                .map(|(p, (m, b))| (p.as_str(), *m, b.as_slice())),
        ),
    )
    .unwrap();
    assert!(Archive::parse(&drifted_zip).is_err());

    // Deflate-compressed descriptor.pb rejected by AgtReader
    let canonical = manifest.canonical().unwrap();
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(&valid_pb).unwrap();
    let deflated_pb = enc.finish().unwrap();
    assert_ne!(deflated_pb.len(), valid_pb.len());
    struct RawZipEntry<'a>(&'a str, Mode, u16, &'a [u8], Vec<u8>);
    let mut entries_raw: Vec<RawZipEntry<'_>> = Vec::new();
    for (p, (m, b)) in &files {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::new(6));
        e.write_all(b).unwrap();
        entries_raw.push(RawZipEntry(
            p.as_str(),
            *m,
            8,
            b.as_slice(),
            e.finish().unwrap(),
        ));
    }
    entries_raw.push(RawZipEntry(
        DESCRIPTOR_PB,
        Mode::Read,
        8,
        &valid_pb,
        deflated_pb,
    ));
    let mut e = DeflateEncoder::new(Vec::new(), Compression::new(6));
    e.write_all(&canonical).unwrap();
    entries_raw.push(RawZipEntry(
        MANIFEST,
        Mode::Read,
        8,
        &canonical,
        e.finish().unwrap(),
    ));

    let mut zip_bytes = Vec::new();
    let mut central = Vec::new();
    for RawZipEntry(name, mode, method, raw, data) in &entries_raw {
        let offset = zip_bytes.len() as u32;
        let mut header = Vec::with_capacity(26);
        for n in [20u16, 1 << 11, *method, 0, 0x21] {
            header.extend(n.to_le_bytes());
        }
        header.extend(crc32fast::hash(raw).to_le_bytes());
        header.extend((data.len() as u32).to_le_bytes());
        header.extend((raw.len() as u32).to_le_bytes());
        header.extend((name.len() as u16).to_le_bytes());
        zip_bytes.extend(0x0403_4b50u32.to_le_bytes());
        zip_bytes.extend(&header);
        zip_bytes.extend(0u16.to_le_bytes());
        zip_bytes.extend(name.as_bytes());
        zip_bytes.extend(data);
        central.extend(0x0201_4b50u32.to_le_bytes());
        central.extend(((3u16 << 8) | 20).to_le_bytes());
        central.extend(&header);
        central.extend([0u8; 8]);
        central.extend(((0o100000 | mode.bits()) << 16).to_le_bytes());
        central.extend(offset.to_le_bytes());
        central.extend(name.as_bytes());
    }
    let cd_offset = zip_bytes.len() as u32;
    let cd_size = central.len() as u32;
    zip_bytes.extend(central);
    zip_bytes.extend(0x0605_4b50u32.to_le_bytes());
    zip_bytes.extend(0u32.to_le_bytes());
    zip_bytes.extend((entries_raw.len() as u16).to_le_bytes());
    zip_bytes.extend((entries_raw.len() as u16).to_le_bytes());
    zip_bytes.extend(cd_size.to_le_bytes());
    zip_bytes.extend(cd_offset.to_le_bytes());
    zip_bytes.extend(0u16.to_le_bytes());
    assert!(AgtReader::open(Cursor::new(&zip_bytes)).is_err());

    // Ensure valid descriptor compiles cleanly with exact expected fields
    let valid_bytes = assemble_unsigned(&manifest, &files).unwrap();
    let parsed = Archive::parse(&valid_bytes).unwrap();
    assert_eq!(parsed.descriptor_pb().agent_id, "zip-test");
    assert_eq!(parsed.descriptor_pb().agent_version, "1.0");
}

fn write_pseudo_random_png(path: &Path, total_bytes: usize) {
    let mut file = fs::File::create(path).unwrap();
    file.write_all(b"\x89PNG\r\n\x1a\n").unwrap();
    let mut remaining = total_bytes - 8;
    // Fast deterministic xorshift64* stream so Deflate/Store payload is incompressible and realistic.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut block = vec![0u8; 64 * 1024];
    let (chunks, _) = block.as_chunks_mut::<8>();
    for chunk in chunks {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        *chunk = state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
    }
    while remaining > 0 {
        let n = remaining.min(block.len());
        file.write_all(&block[..n]).unwrap();
        remaining -= n;
    }
    file.sync_all().unwrap();
}

#[test]
fn archive_larger_than_cache_budget_round_trips_without_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("big-src");
    let pkg_unsigned = tmp.path().join("big-1.0.agt");
    let pkg_signed = tmp.path().join("big-1.0-signed.agt");
    let unpacked_dir = tmp.path().join("big-unpacked");

    scaffold_package(
        &src_dir,
        &InitOptions {
            name: "big-agent".into(),
            namespace: "acme".into(),
            display_name: Some("Big Agent".into()),
            kind: AgentKind::Domain,
            python_minor: "3.12".into(),
        },
    )
    .unwrap();

    // Raw plus extracted payload exceeds the cache budget, even though the file fits.
    let payload_len = 36 * 1024 * 1024;
    let png_path = src_dir.join("assets/banner.png");
    write_pseudo_random_png(&png_path, payload_len);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&png_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // 1. Streaming pack (>35 MiB) succeeds
    let pack_out = Command::new(agt_bin())
        .args([
            "pack",
            src_dir.to_str().unwrap(),
            "--output",
            pkg_unsigned.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pack_out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let archive_len = fs::metadata(&pkg_unsigned).unwrap().len();
    assert!(archive_len > 35 * 1024 * 1024);

    // 2. Streaming sign (>35 MiB) succeeds
    let pki = build_test_pki("acme");
    let cert_path = tmp.path().join("leaf.pem");
    let key_path = tmp.path().join("leaf.key");
    let trust_dir = tmp.path().join("trust");
    fs::write(&cert_path, &pki.leaf_direct_pem).unwrap();
    fs::write(&key_path, &pki.leaf_direct_key_pem).unwrap();
    fs::create_dir(&trust_dir).unwrap();
    fs::write(trust_dir.join("publishers.pem"), &pki.ca_pem).unwrap();
    fs::write(trust_dir.join("revocations.pem"), &pki.ca_crl_pem).unwrap();
    fs::write(
        trust_dir.join("policy.json"),
        serde_json::json!({"certified": ["acme"], "revoked_keys": []}).to_string(),
    )
    .unwrap();

    let sign_out = Command::new(agt_bin())
        .args([
            "sign",
            pkg_unsigned.to_str().unwrap(),
            "--cert",
            cert_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--output",
            pkg_signed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    // 3. Streaming verify & inspect succeed and report accurate size with large_package_risk=false
    let store = TrustStore::from_dir(&trust_dir).unwrap();
    let (verified, trust_res) = verify_archive_file(&pkg_signed, Some(&store)).unwrap();
    assert!(verified.archive_size > 35 * 1024 * 1024);
    assert!(!verified.is_large_package());
    assert!(trust_res.unwrap().certified_namespace);

    let inspect_out = Command::new(agt_bin())
        .args(["inspect", "--json", pkg_signed.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["archive_size"], verified.archive_size);
    assert_eq!(inspect_json["large_package_risk"], false);

    // 4. Streaming unpack succeeds and preserves exact payload bytes
    let unpack_out = Command::new(agt_bin())
        .args([
            "unpack",
            pkg_signed.to_str().unwrap(),
            "--output",
            unpacked_dir.to_str().unwrap(),
            "--verify-trust-dir",
            trust_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        unpack_out.status.success(),
        "unpack failed: {}",
        String::from_utf8_lossy(&unpack_out.stderr)
    );
    assert_eq!(
        fs::metadata(unpacked_dir.join("assets/banner.png"))
            .unwrap()
            .len(),
        payload_len as u64
    );

    // 5. In-memory Archive::parse_file succeeds on >35 MiB AND bypasses the 64 MiB CACHE_BYTES cache
    let parsed = Archive::parse_file(&pkg_signed).unwrap();
    assert_eq!(parsed.archive_size(), verified.archive_size);
    assert!(!archive_cache_contains(parsed.sha256()));
    assert!(archive_cache_used_bytes() <= CACHE_BYTES);
}

#[test]
fn large_package_over_half_gib_displays_risk_warning_and_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("huge-src");
    let pkg_path = tmp.path().join("huge-agent-1.0.agt");
    let local_dir = tmp.path().join("local-managed");
    let reason = "Bundles a 513 MiB offline reference image corpus for air-gapped inspection.";

    scaffold_package(
        &src_dir,
        &InitOptions {
            name: "huge-agent".into(),
            namespace: "acme".into(),
            display_name: Some("Huge Agent".into()),
            kind: AgentKind::Domain,
            python_minor: "3.12".into(),
        },
    )
    .unwrap();

    // Inject large_package_reason into agent.toml
    let toml_path = src_dir.join("agent.toml");
    let original_toml = fs::read_to_string(&toml_path).unwrap();
    let updated_toml = original_toml.replace(
        "icon = \"assets/icon.svg\"",
        &format!("large_package_reason = \"{reason}\"\nicon = \"assets/icon.svg\""),
    );
    fs::write(&toml_path, updated_toml).unwrap();

    // 513 MiB PNG (ZIP Store method 0) -> strictly above 0.5 GiB (512 MiB) LARGE_ARCHIVE_WARN_BYTES.
    let payload_len = (LARGE_ARCHIVE_WARN_BYTES as usize) + 1024 * 1024;
    let png_path = src_dir.join("assets/corpus.png");
    write_pseudo_random_png(&png_path, payload_len);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&png_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // 1. agt pack succeeds and emits large-package risk disclosure
    let pack_out = Command::new(agt_bin())
        .args([
            "pack",
            src_dir.to_str().unwrap(),
            "--output",
            pkg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pack_out.status.success(),
        "pack >0.5 GiB failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_stdout = String::from_utf8(pack_out.stdout).unwrap();
    assert!(pack_stdout.contains("Large package risk (>0.5 GiB)"));
    assert!(pack_stdout.contains(reason));

    let archive_size = fs::metadata(&pkg_path).unwrap().len();
    assert!(archive_size > LARGE_ARCHIVE_WARN_BYTES);

    // 2. agt inspect (text + json) displays risk badge, exact size, and reason
    let inspect_text = Command::new(agt_bin())
        .args(["inspect", pkg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect_text.status.success());
    let inspect_stdout = String::from_utf8(inspect_text.stdout).unwrap();
    assert!(inspect_stdout.contains("Large package risk (>0.5 GiB)"));
    assert!(inspect_stdout.contains(&archive_size.to_string()));
    assert!(inspect_stdout.contains(reason));

    let inspect_json_out = Command::new(agt_bin())
        .args(["inspect", "--json", pkg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect_json_out.status.success());
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_json_out.stdout).unwrap();
    assert_eq!(inspect_json["large_package_risk"], true);
    assert_eq!(inspect_json["archive_size"], archive_size);
    assert_eq!(inspect_json["large_package_reason"], reason);

    // 3. agt verify (text + json) succeeds and reports risk
    let verify_out = Command::new(agt_bin())
        .args(["verify", pkg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify >0.5 GiB failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8(verify_out.stdout).unwrap();
    assert!(verify_stdout.contains("Large package risk (>0.5 GiB)"));
    assert!(verify_stdout.contains(reason));

    // 4. agt install (local dry-run human output + json) displays risk badge & reason
    let install_text = Command::new(agt_bin())
        .env_remove("AEGYCE_CLI_BIN")
        .args([
            "install",
            pkg_path.to_str().unwrap(),
            "--allow-unsigned",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        install_text.status.success(),
        "install >0.5 GiB failed: {}",
        String::from_utf8_lossy(&install_text.stderr)
    );
    let install_stdout = String::from_utf8(install_text.stdout).unwrap();
    assert!(install_stdout.contains("Large package risk (>0.5 GiB)"));
    assert!(install_stdout.contains(&archive_size.to_string()));
    assert!(install_stdout.contains(reason));

    let install_json_out = Command::new(agt_bin())
        .env_remove("AEGYCE_CLI_BIN")
        .args([
            "install",
            pkg_path.to_str().unwrap(),
            "--allow-unsigned",
            "--target",
            "local",
            "--dir",
            local_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(install_json_out.status.success());
    let install_json: serde_json::Value = serde_json::from_slice(&install_json_out.stdout).unwrap();
    assert_eq!(install_json["large_package_risk"], true);
    assert_eq!(install_json["archive_size"], archive_size);
    assert_eq!(install_json["large_package_reason"], reason);
}

#[test]
fn zip_bomb_ratio_guard_and_streaming_secret_utf8_boundary_checks() {
    // 1. Giant-expansion ZIP bomb (>1 MiB uncompressed, >100:1 ratio) is rejected by writer.
    let bomb = vec![b'A'; 2 * 1024 * 1024];
    assert!(zip::write([("knowledge/bomb.txt", Mode::Read, bomb.as_slice())]).is_err());

    // 2. Small repetitive entry (<= 1 MiB) is allowed without false-positive ratio rejection.
    let small_sparse = vec![b' '; 256 * 1024];
    let ok_zip =
        zip::write([("knowledge/sparse.txt", Mode::Read, small_sparse.as_slice())]).unwrap();
    let mut reader = AgtReader::open(Cursor::new(&ok_zip)).unwrap();
    assert_eq!(
        reader
            .read_entry("knowledge/sparse.txt")
            .unwrap()
            .unwrap()
            .len(),
        small_sparse.len()
    );

    // 3. Streaming integrity check detects PRIVATE KEY----- split across a 64 KiB chunk boundary,
    //    and validates multi-byte UTF-8 characters split across a 64 KiB chunk boundary.
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("utf8-src");
    scaffold_package(
        &src_dir,
        &InitOptions {
            name: "boundary-agent".into(),
            namespace: "acme".into(),
            display_name: None,
            kind: AgentKind::Domain,
            python_minor: "3.12".into(),
        },
    )
    .unwrap();

    // Place a 3-byte UTF-8 char ("中") straddling byte 65535..65538 (64 KiB chunk boundary)
    let mut valid_utf8_doc = vec![b'a'; 65535];
    valid_utf8_doc.extend_from_slice("中文边界测试\n".as_bytes());
    let doc_path = src_dir.join("knowledge/overview.md");
    fs::write(&doc_path, &valid_utf8_doc).unwrap();
    let ok_pkg = tmp.path().join("ok.agt");
    let verified = Archive::pack_to_file(&src_dir, &ok_pkg, None).unwrap();
    assert_eq!(verified.descriptor.agent_id, "boundary-agent");

    // Place PRIVATE KEY----- straddling the 64 KiB boundary -> must be rejected!
    let mut secret_doc = vec![b'a'; 65530];
    secret_doc.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\nabc\n");
    fs::write(&doc_path, &secret_doc).unwrap();
    let bad_pkg = tmp.path().join("bad-secret.agt");
    assert!(Archive::pack_to_file(&src_dir, &bad_pkg, None).is_err());

    // Place invalid UTF-8 byte straddling the 64 KiB boundary -> must be rejected!
    let mut bad_utf8 = vec![b'a'; 65535];
    bad_utf8.extend_from_slice(&[0xe4, 0x41, 0x42]);
    fs::write(&doc_path, &bad_utf8).unwrap();
    let bad_utf8_pkg = tmp.path().join("bad-utf8.agt");
    assert!(Archive::pack_to_file(&src_dir, &bad_utf8_pkg, None).is_err());
}
