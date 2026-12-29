use tlb_core::Stamp;

pub struct Adversarial;

impl Adversarial {
    pub fn new() -> Self { Self }

    pub fn run_attack(&self) -> Result<(), String> {
        Ok(())
    }
}