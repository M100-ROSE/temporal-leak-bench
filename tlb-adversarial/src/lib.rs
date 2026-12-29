pub struct Adversarial;

impl Adversarial {
    pub fn new() -> Self {
        Self
    }

    pub fn run_attack(&self) -> Result<(), String> {
        Ok(())
    }
}

impl Default for Adversarial {
    fn default() -> Self {
        Self::new()
    }
}
