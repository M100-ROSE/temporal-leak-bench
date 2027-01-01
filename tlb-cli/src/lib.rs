pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

pub fn usage_line() -> &'static str {
    "Usage: tlb-cli audit <manifest.json> [--out DIR] [--vintages DIR] [--protocol-log FILE] [--gateway PATH] [--evidence DIR] [--wasm FILE] [--wasm-function NAME] [--require-protocol] | tlb-cli benchmark [--out FILE] | tlb-cli verify-evidence <DIR>"
}

pub fn version_line() -> String {
    format!("tlb-cli {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }

    #[test]
    fn usage_line_lists_audit_and_flags() {
        let usage = usage_line();
        for expected in [
            "audit",
            "benchmark",
            "--out",
            "--vintages",
            "--protocol-log",
            "--gateway",
            "--evidence",
            "--wasm",
            "--wasm-function",
        ] {
            assert!(
                usage.contains(expected),
                "usage should contain '{}', got: {}",
                expected,
                usage
            );
        }
    }

    #[test]
    fn version_line_contains_crate_version() {
        let version = version_line();
        assert!(version.starts_with("tlb-cli "), "version: {}", version);
        assert!(
            version.contains(env!("CARGO_PKG_VERSION")),
            "version: {}",
            version
        );
    }
}
