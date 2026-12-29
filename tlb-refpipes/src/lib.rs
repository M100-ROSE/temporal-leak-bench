use std::path::PathBuf;
use tlb_manifest::PipelineManifest;

pub struct RefPipes;

impl RefPipes {
    pub fn new() -> Self {
        Self
    }

    /// Absolute path to the reference pipeline fixtures directory.
    pub fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fixtures")
            .join("refpipes")
    }

    /// Load every `*.json` fixture, sorted by file path for determinism.
    /// Unparseable files are skipped.
    pub fn load_fixtures() -> Vec<PipelineManifest> {
        let dir = Self::fixtures_dir();
        let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect(),
            Err(_) => Vec::new(),
        };
        files.sort();
        files
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .filter_map(|content| serde_json::from_str(&content).ok())
            .collect()
    }

    /// Load a single fixture by file name (e.g. `"clean_ok.json"`).
    pub fn load_by_name(name: &str) -> Result<PipelineManifest, String> {
        let path = Self::fixtures_dir().join(name);
        let content = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        serde_json::from_str(&content).map_err(|e| e.to_string())
    }
}

impl Default for RefPipes {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixtures_dir_is_non_empty() {
        let fixtures = RefPipes::load_fixtures();
        assert!(!fixtures.is_empty(), "expected at least one fixture");
    }

    #[test]
    fn loads_clean_ok_by_name() {
        let manifest = RefPipes::load_by_name("clean_ok.json").unwrap();
        assert!(!manifest.decisions.is_empty());
    }
}
