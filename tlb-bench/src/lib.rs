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

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_default<T: Default>() {}
    fn default_instance<T: Default>() -> T {
        T::default()
    }

    #[test]
    fn new_creates_bench() {
        let bench = Bench::new();
        assert!(bench.run_benchmark().is_ok());
    }

    #[test]
    fn implements_default() {
        assert_default::<Bench>();
        let bench = default_instance::<Bench>();
        assert!(bench.run_benchmark().is_ok());
    }

    #[test]
    fn run_benchmark_returns_ok() {
        let bench = Bench::new();
        assert_eq!(bench.run_benchmark(), Ok(()));
    }

    #[test]
    fn measure_rejects_zero_iterations() {
        let err = measure_audit_fixtures(0).expect_err("zero iterations must fail");
        assert!(
            err.contains("greater than zero"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn measure_single_iteration_matches_direct_findings() {
        let fixtures = tlb_refpipes::RefPipes::load_fixtures();
        assert!(!fixtures.is_empty(), "expected at least one fixture");
        let expected: usize = fixtures
            .iter()
            .map(|m| tlb_detect::StructuralDetector::run_checks(m, None).len())
            .sum();

        let summary = measure_audit_fixtures(1).expect("measurement should succeed");
        assert_eq!(summary.iterations, 1);
        assert_eq!(summary.fixtures, fixtures.len());
        assert_eq!(summary.total_findings, expected);
    }

    #[test]
    fn measure_doubles_findings_with_iterations() {
        let once = measure_audit_fixtures(1).expect("single iteration should succeed");
        let twice = measure_audit_fixtures(2).expect("two iterations should succeed");
        assert_eq!(twice.iterations, 2);
        assert_eq!(twice.fixtures, once.fixtures);
        assert_eq!(twice.total_findings, 2 * once.total_findings);
    }

    #[test]
    fn measure_is_deterministic_across_calls() {
        let first = measure_audit_fixtures(1).expect("first call should succeed");
        let second = measure_audit_fixtures(1).expect("second call should succeed");
        assert_eq!(first.iterations, second.iterations);
        assert_eq!(first.fixtures, second.fixtures);
        assert_eq!(first.total_findings, second.total_findings);
    }
}
