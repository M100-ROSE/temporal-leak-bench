//! F5 — fuzzing determinístico (seeded mutation) do parser de cadeia de evidência.
//!
//! Verifica que `EvidenceChain::deserialize` nunca panica para bytes arbitrários.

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
                input[pos] = b;
            }
            1 => {
                input.remove(pos);
            }
            _ => {
                input.insert(pos, b);
            }
        }
        let _ = serde_json::from_slice::<tlb_dataset::evidence::EvidenceChain>(input);
    }
}

#[test]
fn seeded_mutation_of_valid_evidence_chain_never_panics() {
    // A minimal valid evidence chain JSON
    let base = r#"{"schema_version":1,"entries":[{"path":"f1.txt","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","entry_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"lookups":[]}"#;
    let mut bytes = base.as_bytes().to_vec();
    mutate(&mut bytes, 0xF5_0001, 200);
    let _ = serde_json::from_slice::<tlb_dataset::evidence::EvidenceChain>(&bytes);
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
        let _ = serde_json::from_slice::<tlb_dataset::evidence::EvidenceChain>(&bytes);
    }
}
