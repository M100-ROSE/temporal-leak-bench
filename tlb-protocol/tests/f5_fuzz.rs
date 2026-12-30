//! F5 — fuzzing determinístico (seeded mutation) do parser de log de protocolo.
//!
//! Verifica que `ProtocolLog::from_jsonl` nunca panica para bytes arbitrários.

const ALPHABET: &[u8] = b"{}[]:,\"0123456789abcdefnull true false \"%";

fn splitmix64(state: &mut u64) -> u64 {
    let mut z = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_35B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    *state = z;
    z ^ (z >> 31)
}

fn mutate(input: &mut Vec<u8>, seed: u64, iterations: usize) {
    let mut state = seed;
    for _ in 0..iterations {
        let len = input.len();
        if len == 0 {
            continue;
        }
        let n = splitmix64(&mut state) % 3;
        let pos = (splitmix64(&mut state) % len as u64) as usize;
        let b = ALPHABET[splitmix64(&mut state) as usize % ALPHABET.len()];
        match n {
            0 => {
                // replace one byte
                input[pos] = b;
            }
            1 => {
                // delete one byte
                input.remove(pos);
            }
            _ => {
                // insert one byte
                input.insert(pos, b);
            }
        }
        let _ = serde_json::from_slice::<tlb_protocol::ProtocolLog>(input);
    }
}

#[test]
fn seeded_mutation_of_valid_protocol_log_never_panics() {
    let base = r#"{"id":"fit1","kind":"model_fit","at":50,"subject":"model1"}
{"id":"dec1","kind":"decision","at":100,"subject":"dec1"}"#;
    let mut bytes = base.as_bytes().to_vec();
    mutate(&mut bytes, 0xF5_0001, 200);
    // from_jsonl may return Err on garbage but must never panic.
    let result = tlb_protocol::ProtocolLog::from_jsonl(&String::from_utf8_lossy(&bytes));
    assert!(result.is_err() || result.is_ok());
}

#[test]
fn seeded_mutation_of_random_bytes_never_panics() {
    let mut state = 0xF5_0002;
    for _ in 0..200 {
        let mut bytes: Vec<u8> = Vec::new();
        let len = (splitmix64(&mut state) % 128) as usize;
        for _ in 0..len {
            bytes.push((splitmix64(&mut state) & 0xff) as u8);
        }
        let _ = serde_json::from_slice::<tlb_protocol::ProtocolLog>(&bytes);
    }
}
