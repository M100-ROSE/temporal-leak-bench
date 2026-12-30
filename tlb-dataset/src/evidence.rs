use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupPolicy {
    StrictAsOf,
    LatestWins,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupDecl {
    pub id: String,
    pub feature: String,
    pub policy: LookupPolicy,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEntry {
    pub path: String,
    pub sha256: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceChain {
    pub schema_version: u32,
    pub entries: Vec<EvidenceEntry>,
    pub lookups: Vec<LookupDecl>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceFact {
    pub release_time: i128,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct ResolvedLookup {
    pub id: String,
    pub feature: String,
    pub policy: LookupPolicy,
    pub path: String,
    pub facts: Vec<EvidenceFact>,
}

#[derive(Clone, Debug, Default)]
pub struct EvidenceData {
    lookups: BTreeMap<String, Vec<ResolvedLookup>>,
}

impl EvidenceData {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_lookup(&mut self, lookup: ResolvedLookup) {
        self.lookups
            .entry(lookup.feature.clone())
            .or_default()
            .push(lookup);
    }

    pub fn is_empty(&self) -> bool {
        self.lookups.is_empty()
    }

    pub fn lookups_for(&self, feature: &str) -> &[ResolvedLookup] {
        self.lookups
            .get(feature)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedBundle {
    pub address: String,
    pub chain: EvidenceChain,
    pub files: BTreeMap<String, Vec<u8>>,
    pub evidence: EvidenceData,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn validate_rel_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("empty path".to_string());
    }
    if path.contains('\\') {
        return Err(format!("path contains backslash: '{}'", path));
    }
    if path.contains('/') {
        return Err(format!("path must be flat (no '/'): '{}'", path));
    }
    if path == "." || path == ".." {
        return Err(format!("unsafe path component in '{}'", path));
    }
    if path == "chain.json" {
        return Err("path 'chain.json' is reserved".to_string());
    }
    Ok(())
}

fn parse_facts(bytes: &[u8], path: &str) -> Result<Vec<EvidenceFact>, String> {
    serde_json::from_slice::<Vec<EvidenceFact>>(bytes)
        .map_err(|e| format!("invalid facts file '{}': {}", path, e))
}

fn resolve_lookups(
    lookups: &[LookupDecl],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<EvidenceData, String> {
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    let mut evidence = EvidenceData::new();
    for lookup in lookups {
        if lookup.id.is_empty() {
            return Err("empty lookup id".to_string());
        }
        if !ids.insert(lookup.id.as_str()) {
            return Err(format!("duplicate lookup id: '{}'", lookup.id));
        }
        validate_rel_path(&lookup.path)?;
        let bytes = files.get(&lookup.path).ok_or_else(|| {
            format!(
                "lookup '{}' points to missing path '{}'",
                lookup.id, lookup.path
            )
        })?;
        let facts = parse_facts(bytes, &lookup.path)?;
        evidence.add_lookup(ResolvedLookup {
            id: lookup.id.clone(),
            feature: lookup.feature.clone(),
            policy: lookup.policy,
            path: lookup.path.clone(),
            facts,
        });
    }
    Ok(evidence)
}

fn build_chain(files: &[(&str, &[u8])], lookups: &[LookupDecl]) -> Result<EvidenceChain, String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut entries = Vec::with_capacity(files.len());
    let mut prev_hash = ZERO_HASH.to_string();
    for (path, bytes) in files {
        validate_rel_path(path)?;
        if !seen.insert(path) {
            return Err(format!("duplicate file path: '{}'", path));
        }
        let sha256 = sha256_hex(bytes);
        let entry_hash = sha256_hex(format!("{}:{}:{}", prev_hash, path, sha256).as_bytes());
        entries.push(EvidenceEntry {
            path: path.to_string(),
            sha256,
            prev_hash: prev_hash.clone(),
            entry_hash: entry_hash.clone(),
        });
        prev_hash = entry_hash;
    }
    Ok(EvidenceChain {
        schema_version: 1,
        entries,
        lookups: lookups.to_vec(),
    })
}

pub fn create_bundle(
    root: &Path,
    files: &[(&str, &[u8])],
    lookups: &[LookupDecl],
) -> Result<PathBuf, String> {
    let chain = build_chain(files, lookups)?;
    let file_map: BTreeMap<String, Vec<u8>> = files
        .iter()
        .map(|(p, b)| (p.to_string(), b.to_vec()))
        .collect();
    resolve_lookups(lookups, &file_map)?;

    let canonical = serde_json::to_string(&chain).map_err(|e| e.to_string())?;
    let address = sha256_hex(canonical.as_bytes());
    let bundle_dir = root.join(&address);
    fs::create_dir_all(&bundle_dir).map_err(|e| {
        format!(
            "failed to create bundle dir '{}': {}",
            bundle_dir.display(),
            e
        )
    })?;
    fs::write(bundle_dir.join("chain.json"), canonical.as_bytes())
        .map_err(|e| format!("failed to write chain.json: {}", e))?;
    for (path, bytes) in files {
        let target = bundle_dir.join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir for '{}': {}", path, e))?;
        }
        fs::write(&target, bytes).map_err(|e| format!("failed to write '{}': {}", path, e))?;
    }
    Ok(bundle_dir)
}

pub fn verify_bundle(dir: &Path) -> Result<VerifiedBundle, String> {
    let chain_path = dir.join("chain.json");
    let chain_bytes =
        fs::read(&chain_path).map_err(|e| format!("failed to read chain.json: {}", e))?;
    let chain_str = std::str::from_utf8(&chain_bytes)
        .map_err(|_| "chain.json is not valid UTF-8".to_string())?;
    let chain: EvidenceChain =
        serde_json::from_str(chain_str).map_err(|e| format!("invalid chain.json: {}", e))?;
    if chain.schema_version != 1 {
        return Err(format!(
            "unsupported chain schema_version: {}",
            chain.schema_version
        ));
    }
    let canonical = serde_json::to_string(&chain).map_err(|e| e.to_string())?;
    if canonical.as_bytes() != chain_bytes.as_slice() {
        return Err("chain.json is not in canonical form".to_string());
    }

    let address = sha256_hex(canonical.as_bytes());
    let basename = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "bundle directory has no valid basename".to_string())?;
    if basename != address {
        return Err(format!(
            "bundle directory name '{}' does not match address '{}'",
            basename, address
        ));
    }

    let mut expected: BTreeSet<String> = BTreeSet::new();
    expected.insert("chain.json".to_string());
    let mut prev_hash = ZERO_HASH.to_string();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in &chain.entries {
        validate_rel_path(&entry.path)?;
        if !expected.insert(entry.path.clone()) {
            return Err(format!("duplicate entry path: '{}'", entry.path));
        }
        if entry.prev_hash != prev_hash {
            return Err(format!("prev_hash mismatch at '{}'", entry.path));
        }
        let bytes = fs::read(dir.join(&entry.path))
            .map_err(|e| format!("failed to read payload '{}': {}", entry.path, e))?;
        let sha256 = sha256_hex(&bytes);
        if sha256 != entry.sha256 {
            return Err(format!("sha256 mismatch for '{}'", entry.path));
        }
        let entry_hash = sha256_hex(format!("{}:{}:{}", prev_hash, entry.path, sha256).as_bytes());
        if entry_hash != entry.entry_hash {
            return Err(format!("entry_hash mismatch at '{}'", entry.path));
        }
        prev_hash = entry_hash;
        files.insert(entry.path.clone(), bytes);
    }

    let mut actual: BTreeSet<String> = BTreeSet::new();
    let read_dir = fs::read_dir(dir)
        .map_err(|e| format!("failed to read bundle dir '{}': {}", dir.display(), e))?;
    for item in read_dir {
        let item = item.map_err(|e| format!("failed to read directory entry: {}", e))?;
        let file_type = item
            .file_type()
            .map_err(|e| format!("failed to read entry type: {}", e))?;
        if !file_type.is_file() {
            return Err(format!(
                "unexpected non-file entry '{}' in bundle",
                item.file_name().to_string_lossy()
            ));
        }
        let name = item
            .file_name()
            .to_str()
            .ok_or_else(|| "non UTF-8 file name in bundle".to_string())?
            .to_string();
        actual.insert(name);
    }
    if actual != expected {
        return Err(format!(
            "bundle file set mismatch: expected {:?}, found {:?}",
            expected, actual
        ));
    }

    let evidence = resolve_lookups(&chain.lookups, &files)?;

    Ok(VerifiedBundle {
        address,
        chain,
        files,
        evidence,
    })
}
