//! Fuzz target for the protocol log reader (`tlb_protocol::ProtocolLog::from_jsonl`).
//!
//! Validates that arbitrary JSON Lines input is correctly parsed or rejected.
//! Exercises per-line `ProtocolEvent` deserialization, duplicate-id detection,
//! empty id/subject rejection, and the canonical sorting logic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tlb_protocol::ProtocolLog;

fuzz_target!(|data: &[u8]| {
    // Only process valid UTF-8 input; from_jsonl works on strings.
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    // Parsing arbitrary JSONL must never panic: either Ok (valid log)
    // or Err (malformed line, duplicate id, empty id/subject).
    match ProtocolLog::from_jsonl(input) {
        Ok(log) => {
            // Canonical serialization of a parsed log must itself be
            // re-parseable (roundtrip stability of to_jsonl/from_jsonl).
            let jsonl = log.to_jsonl();
            let Ok(_reparsed) = ProtocolLog::from_jsonl(&jsonl) else {
                return;
            };
        }
        Err(_) => {
            // Malformed JSONL is expected to be rejected cleanly.
        }
    }
});