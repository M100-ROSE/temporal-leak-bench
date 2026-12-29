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
