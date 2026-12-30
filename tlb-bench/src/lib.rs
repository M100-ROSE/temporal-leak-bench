use std::time::Instant;

pub struct Bench;

impl Bench {
    pub fn new() -> Self {
        Self
    }

    pub fn run_benchmark(&self) -> Result<(), String> {
        Ok(())
    }
}

impl Default for Bench {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchSummary {
    pub iterations: usize,
    pub fixtures: usize,
    pub total_findings: usize,
    pub elapsed_ms: u128,
}

pub fn measure_audit_fixtures(iterations: usize) -> Result<BenchSummary, String> {
    if iterations == 0 {
        return Err("iterations must be greater than zero".to_string());
    }

    let fixtures = tlb_refpipes::RefPipes::load_fixtures();
    let start = Instant::now();
    let mut total_findings = 0usize;
    for _ in 0..iterations {
        for manifest in &fixtures {
            total_findings += tlb_detect::StructuralDetector::run_checks(manifest, None).len();
        }
    }
    let elapsed_ms = start.elapsed().as_millis();

    Ok(BenchSummary {
        iterations,
        fixtures: fixtures.len(),
        total_findings,
        elapsed_ms,
    })
}

/// Parse a Cargo.lock file and emit an SBOM (Software Bill of Materials) JSON.
///
/// Expected to receive the raw content of a Cargo.lock file (as typically found at
/// the repository root). The function extracts `[[package]]` entries and produces a
/// JSON array of objects with `name` and `version` fields.
///
/// The caller is responsible for providing the correct file content; the function
/// does not perform filesystem I/O.
pub fn emit_sbom(cargo_lock: &str) -> Result<String, String> {
    let mut packages = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;

    for line in cargo_lock.lines() {
        let trimmed = line.trim();
        // Detect start of a new package block: [package] or [[package]]
        if trimmed == "[package]" || trimmed == "[[package]]" {
            // Emit previous block before resetting
            if let (Some(name), Some(version)) = (&current_name, &current_version) {
                packages.push(serde_json::json!({
                    "name": name,
                    "version": version
                }));
            }
            current_name = None;
            current_version = None;
            continue;
        }
        // Stop processing at non-package sections ([metadata], etc.)
        if trimmed.starts_with('[') && trimmed != "[package]" && trimmed != "[[package]]" {
            if let (Some(name), Some(version)) = (&current_name, &current_version) {
                packages.push(serde_json::json!({
                    "name": name,
                    "version": version
                }));
            }
            current_name = None;
            current_version = None;
            continue;
        }
        if let Some(pos) = trimmed.find('=') {
            let key = trimmed[..pos].trim();
            let val = trimmed[pos + 1..].trim();
            let val = val.trim_matches('"');
            if key == "name" {
                current_name = Some(val.to_string());
            } else if key == "version" {
                current_version = Some(val.to_string());
            }
        }
    }
    // Emit last package if file ends without a trailing marker
    if let (Some(name), Some(version)) = (&current_name, &current_version) {
        packages.push(serde_json::json!({
            "name": name,
            "version": version
        }));
    }

    let sbom = serde_json::json!({
        "schema": "cargo-lock-v1",
        "packages": packages
    });

    Ok(sbom.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_sbom_empty_lock() {
        let lock = r#"[metadata]"#;
        let result = emit_sbom(lock);
        assert!(result.is_ok());
        let sbom: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(sbom["schema"], "cargo-lock-v1");
        assert_eq!(sbom["packages"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn emit_sbom_with_packages() {
        let lock = r#"[package]
name = "serde"
version = "1.0.190"

[package]
name = "tlb-core"
version = "0.1.0""#;
        let result = emit_sbom(lock);
        assert!(result.is_ok());
        let sbom: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(sbom["schema"], "cargo-lock-v1");
        let pkgs = sbom["packages"].as_array().unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0]["name"], "serde");
        assert_eq!(pkgs[0]["version"], "1.0.190");
        assert_eq!(pkgs[1]["name"], "tlb-core");
        assert_eq!(pkgs[1]["version"], "0.1.0");
    }

    #[test]
    fn emit_sbom_roundtrip() {
        let lock = r#"[package]
name = "serde"
version = "1"

[package]
name = "serde_json"
version = "1.0.119"

[package]
name = "sha2"
version = "0.10.8""#;
        let result = emit_sbom(lock);
        assert!(result.is_ok());
        let sbom_str = result.unwrap();
        // Parse back and verify schema
        let sbom: serde_json::Value = serde_json::from_str(&sbom_str).unwrap();
        assert_eq!(sbom["schema"].as_str(), Some("cargo-lock-v1"));
        let pkgs = sbom["packages"].as_array().unwrap();
        assert_eq!(pkgs.len(), 3);
    }
}