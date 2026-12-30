//! F5 — fuzzing determinístico (seeded mutation) do parser de manifesto.
//!
//! Cobre o alvo equivalente ao cargo-fuzz `fuzz_manifest`: nenhum byte arbitrário
//! pode causar panic no `serde_json::from_str::<PipelineManifest>`.

use tlb_manifest::PipelineManifest;

fn splitmix64(state: &mut u64) -> u64 {
    let mut z = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_35B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    *state = z;
    z ^ (z >> 31)
}

const ALPHABET: &[u8] = b"{}[]:,\"0123456789abcdefnull true false \"%";

fn mutate(base: &[u8], seed: u64, iterations: usize) {
    let mut state = seed;
    for _ in 0..iterations {
        let mut bytes = base.to_vec();
        let n = splitmix64(&mut state) as usize % 4;
        let pos = if bytes.is_empty() {
            0
        } else {
            splitmix64(&mut state) as usize % bytes.len()
        };
        match n {
            0 => {
                // replace one byte with a random alphabet byte or arbitrary byte
                if !bytes.is_empty() {
                    let b = if splitmix64(&mut state) % 2 == 0 {
                        ALPHABET[splitmix64(&mut state) as usize % ALPHABET.len()]
                    } else {
                        (splitmix64(&mut state) & 0xff) as u8
                    };
                    bytes[pos] = b;
                }
            }
            1 => {
                // delete one byte
                bytes.remove(pos);
            }
            2 => {
                // insert one byte
                let b = ALPHABET[splitmix64(&mut state) as usize % ALPHABET.len()];
                bytes.insert(pos, b);
            }
            _ => {
                // swap adjacent bytes
                if bytes.len() > 1 {
                    let other = splitmix64(&mut state) as usize % bytes.len();
                    bytes.swap(pos, other);
                }
            }
        }
        let _ = serde_json::from_slice::<PipelineManifest>(&bytes);
    }
}

fn load_fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../fixtures/refpipes/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    std::fs::read(&path).expect("fixture must be readable")
}

#[test]
fn seeded_mutation_of_manifest_never_panics() {
    let clean = load_fixture("clean_ok.json");
    let l1 = load_fixture("l1_future.json");
    mutate(&clean, 0xF5_0001, 200);
    mutate(&l1, 0xF5_0002, 200);
}

#[test]
fn seeded_mutation_of_random_bytes_never_panics() {
    let mut state = 0xF5_0003;
    for _ in 0..200 {
        let len = (splitmix64(&mut state) % 128) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|_| (splitmix64(&mut state) & 0xff) as u8)
            .collect();
        let _ = serde_json::from_slice::<PipelineManifest>(&bytes);
    }
}
