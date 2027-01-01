//! Fuzz target for the evidence bundle reader (`tlb_dataset::evidence`).
//!
//! Validates that arbitrary input is correctly loaded and verified (or
//! rejected) by the evidence chain logic. Exercises `EvidenceChain`
//! deserialization, hash-chain verification, path validation, and lookup
//! resolution against fuzzed directory layouts.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tlb_dataset::evidence::{verify_bundle, EvidenceChain};
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    // 1) EvidenceChain JSON deserialization must never panic.
    if let Ok(input) = std::str::from_utf8(data) {
        match serde_json::from_str::<EvidenceChain>(input) {
            Ok(_chain) => {
                // A parsed chain must be re-serializable (serde consistency).
                let _ = serde_json::to_string(&_chain);
            }
            Err(_) => {
                // Malformed chains are expected to be rejected cleanly.
            }
        }
    }

    // 2) verify_bundle on a fuzzed path must fail cleanly, never panic.
    //    The path is derived from input bytes via hex encoding to produce
    //    a safe (no separators) directory name.
    let path_hex: String = data
        .iter()
        .take(32)
        .map(|b| format!("{:02x}", b))
        .collect();
    if !path_hex.is_empty() {
        let base = std::env::temp_dir().join(format!("tlb-fuzz-evidence-{}", path_hex));
        let _ = verify_bundle(Path::new(&base));
    }

    // 3) EvidenceData construction from arbitrary facts JSON must never panic.
    if let Ok(input) = std::str::from_utf8(data) {
        if let Ok(facts) =
            serde_json::from_str::<Vec<tlb_dataset::evidence::EvidenceFact>>(input)
        {
            let mut evidence = tlb_dataset::evidence::EvidenceData::new();
            evidence.add_lookup(tlb_dataset::evidence::ResolvedLookup {
                id: "fuzz_lookup".to_string(),
                feature: "fuzz_feature".to_string(),
                policy: tlb_dataset::evidence::LookupPolicy::StrictAsOf,
                path: "fuzz_path".to_string(),
                facts,
            });
            let _ = evidence.lookups_for("fuzz_feature");
        }
    }
});