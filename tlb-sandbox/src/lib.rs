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
