pub struct Sandbox;

impl Sandbox {
    pub fn new() -> Self {
        Self
    }

    pub fn execute<F>(&self, f: F) -> Result<String, String>
    where
        F: FnOnce() -> Result<String, String>,
    {
        f()
    }
}

impl Default for Sandbox {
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
    fn new_creates_sandbox() {
        let sandbox = Sandbox::new();
        assert_eq!(
            sandbox.execute(|| Ok("valor".to_string())),
            Ok("valor".into())
        );
    }

    #[test]
    fn implements_default() {
        assert_default::<Sandbox>();
        let sandbox = default_instance::<Sandbox>();
        assert_eq!(
            sandbox.execute(|| Ok("valor".to_string())),
            Ok("valor".into())
        );
    }

    #[test]
    fn execute_returns_closure_value() {
        let sandbox = Sandbox::new();
        let result = sandbox.execute(|| Ok("valor".to_string()));
        assert_eq!(result, Ok("valor".to_string()));
    }

    #[test]
    fn execute_propagates_closure_error() {
        let sandbox = Sandbox::new();
        let result = sandbox.execute(|| Err("falha".to_string()));
        assert_eq!(result, Err("falha".to_string()));
    }
}
