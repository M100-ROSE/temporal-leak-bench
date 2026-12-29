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
    ///
    /// Rejects empty names, names containing `/`, `\`, `..` or `:`, and names
    /// that do not end with `.json`, before joining with the fixtures
    /// directory.
    pub fn load_by_name(name: &str) -> Result<PipelineManifest, String> {
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name.contains(':')
            || !name.ends_with(".json")
        {
            return Err(format!("invalid fixture name: '{}'", name));
        }
        let path = Self::fixtures_dir().join(name);
        let content = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read fixture '{}': {}", name, e))?;
        serde_json::from_str(&content)
            .map_err(|e| format!("failed to parse fixture '{}': {}", name, e))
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

    #[test]
    fn load_by_name_returns_err_for_missing_or_invalid() {
        let name = "does_not_exist.json";
        let err = RefPipes::load_by_name(name).unwrap_err();
        assert!(
            err.contains(name),
            "error should include fixture name: {}",
            err
        );
    }

    #[test]
    fn all_fixtures_parse_and_have_expected_schema_version() {
        // Derive the expected set from the fixtures directory instead of
        // hard-coding a count, so adding fixtures does not break this test
        // while a broken fixture does.
        let dir = RefPipes::fixtures_dir();
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .expect("fixtures dir must be readable")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
            .filter_map(|path| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
            })
            .collect();
        names.sort();

        let fixtures = RefPipes::load_fixtures();
        assert_eq!(
            fixtures.len(),
            names.len(),
            "every top-level .json fixture must parse: {:?}",
            names
        );
        for name in &names {
            let manifest = RefPipes::load_by_name(name)
                .unwrap_or_else(|e| panic!("fixture {} must parse: {}", name, e));
            assert_eq!(
                manifest.schema_version, 1,
                "fixture {} schema_version",
                name
            );
        }
    }

    #[test]
    fn specific_f2_fixtures_are_loadable() {
        for name in [
            "l3_clean.json",
            "l3_positive.json",
            "l3_ambiguous.json",
            "l5_vintage_clean.json",
            "l5_vintage_positive.json",
            "l5_vintage_ambiguous.json",
            "l7_clean.json",
            "l7_positive.json",
            "l7_ambiguous.json",
            "l8_clean.json",
            "l8_positive.json",
            "l8_ambiguous.json",
            "l9_clean.json",
            "l9_positive.json",
            "l9_ambiguous.json",
            "l10_clean.json",
            "l10_positive.json",
            "l10_ambiguous.json",
        ] {
            let manifest = RefPipes::load_by_name(name)
                .unwrap_or_else(|e| panic!("fixture {} must parse: {}", name, e));
            assert!(!manifest.decisions.is_empty(), "{} has no decisions", name);
        }
    }

    #[test]
    fn fixtures_dir_points_to_existing_directory() {
        assert!(RefPipes::fixtures_dir().is_dir());
    }

    #[test]
    fn new_and_default_exist() {
        let _ = RefPipes::new();
        fn assert_default<T: Default>() {}
        assert_default::<RefPipes>();
    }

    #[test]
    fn load_by_name_rejects_unsafe_names() {
        for name in [
            "../clean_ok.json",
            "sub/clean_ok.json",
            "sub\\clean_ok.json",
            "clean_ok.txt",
            "C:clean_ok.json",
            "",
        ] {
            assert!(
                RefPipes::load_by_name(name).is_err(),
                "name {:?} must be rejected",
                name
            );
        }
        assert!(RefPipes::load_by_name("clean_ok.json").is_ok());
    }
}
