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

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_default<T: Default>() {}
    fn default_instance<T: Default>() -> T {
        T::default()
    }

    #[test]
    fn new_creates_adversarial() {
        let adversarial = Adversarial::new();
        assert!(adversarial.run_attack().is_ok());
    }

    #[test]
    fn implements_default() {
        assert_default::<Adversarial>();
        let adversarial = default_instance::<Adversarial>();
        assert!(adversarial.run_attack().is_ok());
    }

    #[test]
    fn run_attack_returns_ok() {
        let adversarial = Adversarial::new();
        assert_eq!(adversarial.run_attack(), Ok(()));
    }
}
