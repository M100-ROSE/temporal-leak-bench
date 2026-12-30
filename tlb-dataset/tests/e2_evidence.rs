use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use tlb_dataset::evidence::{create_bundle, verify_bundle, LookupDecl, LookupPolicy};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "tlb_dataset_e2_{}_{}_{}_{}",
            tag,
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    fn root(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const FACTS: &[u8] = br#"[{"release_time":50,"value":"a"},{"release_time":200,"value":"b"}]"#;
const MANIFEST: &[u8] = br#"{"schema_version":1}"#;
const REPORT: &[u8] = br#"{"ok":true}"#;

fn lookup() -> LookupDecl {
    LookupDecl {
        id: "lk1".to_string(),
        feature: "ev".to_string(),
        policy: LookupPolicy::StrictAsOf,
        path: "facts.json".to_string(),
    }
}

fn files() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("manifest.json", MANIFEST),
        ("report.json", REPORT),
        ("facts.json", FACTS),
    ]
}

fn make_bundle(dir: &TempDir) -> PathBuf {
    create_bundle(dir.root(), &files(), &[lookup()]).expect("create_bundle must succeed")
}

#[test]
fn create_and_verify_bundle_roundtrip() {
    let dir = TempDir::new("roundtrip");
    let bundle_dir = make_bundle(&dir);

    let address = bundle_dir
        .file_name()
        .and_then(|n| n.to_str())
        .expect("bundle dir must have a UTF-8 basename")
        .to_string();
    assert_eq!(address.len(), 64, "address must be 64 hex chars: {address}");
    assert!(
        address
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "address must be lowercase hex only: {address}"
    );

    let bundle = verify_bundle(&bundle_dir).expect("verify_bundle must succeed");
    assert_eq!(bundle.address, address);
    assert_eq!(
        bundle.files.get("manifest.json").map(|v| v.as_slice()),
        Some(MANIFEST),
        "manifest.json payload must be recovered"
    );
    assert_eq!(
        bundle.files.get("report.json").map(|v| v.as_slice()),
        Some(REPORT),
        "report.json payload must be recovered"
    );
    assert_eq!(
        bundle.files.get("facts.json").map(|v| v.as_slice()),
        Some(FACTS),
        "facts.json payload must be recovered"
    );

    assert!(!bundle.evidence.is_empty(), "evidence must not be empty");
    let lookups = bundle.evidence.lookups_for("ev");
    assert_eq!(lookups.len(), 1, "expected one lookup for feature ev");
    assert_eq!(lookups[0].id, "lk1");
    assert_eq!(lookups[0].feature, "ev");
    assert_eq!(lookups[0].path, "facts.json");
    assert!(matches!(lookups[0].policy, LookupPolicy::StrictAsOf));
    assert!(
        bundle.evidence.lookups_for("other").is_empty(),
        "lookup for feature ev must not leak into another feature"
    );
}

#[test]
fn one_byte_changed_in_payload_fails_verification() {
    let dir = TempDir::new("payload_tamper");
    let bundle_dir = make_bundle(&dir);
    verify_bundle(&bundle_dir).expect("fresh bundle must verify");

    let facts_path = bundle_dir.join("facts.json");
    let mut bytes = fs::read(&facts_path).expect("read facts.json");
    let pos = bytes
        .iter()
        .position(|b| *b == b'a')
        .expect("facts.json must contain the byte 'a'");
    bytes[pos] = b'b';
    fs::write(&facts_path, &bytes).expect("write tampered facts.json");

    assert!(
        verify_bundle(&bundle_dir).is_err(),
        "one-byte payload change must be rejected"
    );
}

#[test]
fn one_byte_changed_in_chain_json_fails_verification() {
    let dir = TempDir::new("chain_tamper");
    let bundle_dir = make_bundle(&dir);
    verify_bundle(&bundle_dir).expect("fresh bundle must verify");

    let chain_path = bundle_dir.join("chain.json");
    let mut bytes = fs::read(&chain_path).expect("read chain.json");
    bytes.push(b'\n');
    fs::write(&chain_path, &bytes).expect("write tampered chain.json");

    assert!(
        verify_bundle(&bundle_dir).is_err(),
        "one-byte change in chain.json must be rejected"
    );
}

#[test]
fn extra_file_in_bundle_fails_verification() {
    let dir = TempDir::new("extra_file");
    let bundle_dir = make_bundle(&dir);
    verify_bundle(&bundle_dir).expect("fresh bundle must verify");

    fs::write(bundle_dir.join("extra.txt"), b"unexpected").expect("write extra file");

    assert!(
        verify_bundle(&bundle_dir).is_err(),
        "an extra file in the bundle must be rejected"
    );
}

#[test]
fn create_bundle_rejects_lookup_for_missing_path() {
    let dir = TempDir::new("missing_path");
    let bad_lookup = LookupDecl {
        id: "lk1".to_string(),
        feature: "ev".to_string(),
        policy: LookupPolicy::StrictAsOf,
        path: "missing.json".to_string(),
    };
    let result = create_bundle(dir.root(), &files(), &[bad_lookup]);
    assert!(
        result.is_err(),
        "create_bundle must return Err when a lookup points to a non-existent path"
    );
}

#[test]
fn lookup_policy_serde_accepts_only_known_policies() {
    let strict: LookupPolicy =
        serde_json::from_str("\"strict_as_of\"").expect("strict_as_of must deserialize");
    assert!(matches!(strict, LookupPolicy::StrictAsOf));
    assert_eq!(
        serde_json::to_string(&LookupPolicy::StrictAsOf).unwrap(),
        "\"strict_as_of\""
    );

    let latest: LookupPolicy =
        serde_json::from_str("\"latest_wins\"").expect("latest_wins must deserialize");
    assert!(matches!(latest, LookupPolicy::LatestWins));
    assert_eq!(
        serde_json::to_string(&LookupPolicy::LatestWins).unwrap(),
        "\"latest_wins\""
    );

    assert!(
        serde_json::from_str::<LookupPolicy>("\"count_entries\"").is_err(),
        "unknown policy count_entries must be rejected"
    );
}
