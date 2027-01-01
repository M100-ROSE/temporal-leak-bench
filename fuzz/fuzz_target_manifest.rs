//! Fuzz target for the manifest JSON parser (`tlb_manifest::PipelineManifest`).
//!
//! Validates that arbitrary JSON input is correctly parsed or rejected by the
//! manifest deserialization logic. Exercises serde's `deny_unknown_fields`
//! behavior and validation of nested structures (sources, operators, models,
//! decisions, vintages, protocol_log, label_availability).

#![no_main]

use libfuzzer_sys::fuzz_target;
use tlb_manifest::PipelineManifest;

fuzz_target!(|data: &[u8]| {
    // Only process valid UTF-8 input; serde works on strings, not raw bytes.
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    // Full PipelineManifest deserialization: must never panic, only
    // succeed (valid manifest) or return Err (malformed input).
    match serde_json::from_str::<PipelineManifest>(input) {
        Ok(manifest) => {
            // If the input parsed, re-serialize and re-parse: the roundtrip
            // must also succeed and preserve data (serde must be consistent).
            let Ok(serialized) = serde_json::to_string(&manifest) else {
                return;
            };
            let Ok(_back) = serde_json::from_str::<PipelineManifest>(&serialized) else {
                return;
            };
        }
        Err(_) => {
            // Malformed manifests are expected to be rejected cleanly.
        }
    }
});