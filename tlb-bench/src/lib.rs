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
}
