use std::collections::HashMap;
use std::fs;

use tlb_core::{Vintage, VintageChain};

pub struct DatasetStore {
    chains: HashMap<String, VintageChain>,
}

impl DatasetStore {
    pub fn new() -> Self {
        DatasetStore {
            chains: HashMap::new(),
        }
    }

    pub fn add_chain(&mut self, source_id: String, chain: VintageChain) {
        self.chains.insert(source_id, chain);
    }

    pub fn get_chain(&self, source_id: &str) -> Option<&VintageChain> {
        self.chains.get(source_id)
    }

    pub fn version_at(&self, source_id: &str, t: i128) -> Option<&Vintage> {
        self.get_chain(source_id).and_then(|c| c.version_at(t))
    }

    pub fn is_complete(&self, source_id: &str, t: i128) -> bool {
        self.get_chain(source_id).is_some_and(|c| c.is_complete(t))
    }

    /// Carrega as cadeias de vintages de um diretório.
    ///
    /// - Diretório inexistente retorna `Ok` com um store vazio (a ausência de
    ///   cadeias é tratada como `Indeterminate` pelo detector L5).
    /// - Entradas que não são arquivos (subdiretórios) e arquivos fora do
    ///   padrão `chain_<id>.json` são ignorados.
    /// - Arquivos `chain_<id>.json` que falham ao ser lidos ou que contêm JSON
    ///   inválido retornam `Err(String)` com o nome do arquivo e o erro; falhas
    ///   não são silenciadas.
    pub fn load_from_dir(dir: &str) -> Result<Self, String> {
        let mut store = DatasetStore::new();
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return Ok(store),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            match entry.file_type() {
                Ok(ft) if ft.is_file() => {}
                _ => continue,
            }
            let path = entry.path();
            let file_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            let id = match file_name
                .strip_prefix("chain_")
                .and_then(|f| f.strip_suffix(".json"))
            {
                Some(id) => id.to_string(),
                None => continue,
            };
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read vintage chain '{}': {}", file_name, e))?;
            let vintages: Vec<Vintage> = serde_json::from_str(&content)
                .map_err(|e| format!("failed to parse vintage chain '{}': {}", file_name, e))?;
            let chain = VintageChain { chain: vintages };
            store.chains.insert(id, chain);
        }
        Ok(store)
    }

    pub fn save_to_dir(&self, dir: &str) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        for (source_id, chain) in &self.chains {
            let path = format!("{}/chain_{}.json", dir, source_id);
            let json =
                serde_json::to_string_pretty(chain.revisions()).map_err(|e| e.to_string())?;
            fs::write(&path, json).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

impl Default for DatasetStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::{Interval, Stamp};

    fn test_chain() -> VintageChain {
        let mut chain = VintageChain::new();
        chain.add(Vintage {
            release_time: 5,
            valid_interval: Interval::point(Stamp::new(5)),
            value: "v1".to_string(),
        });
        chain.add(Vintage {
            release_time: 10,
            valid_interval: Interval::point(Stamp::new(10)),
            value: "v2".to_string(),
        });
        chain
    }

    #[test]
    fn version_at_and_is_complete() {
        let mut store = DatasetStore::new();
        store.add_chain("chain1".to_string(), test_chain());

        // t = 5: versão vigente é a primeira (release_time <= t e intervalo contém t)
        let v = store
            .version_at("chain1", 5)
            .expect("deve existir versão em t=5");
        assert_eq!(v.value, "v1");

        // t = 7: nenhuma versão vigente
        assert!(store.version_at("chain1", 7).is_none());
        assert!(!store.is_complete("chain1", 7));

        // t = 10: versão vigente é a segunda
        let v = store
            .version_at("chain1", 10)
            .expect("deve existir versão em t=10");
        assert_eq!(v.value, "v2");
        assert!(store.is_complete("chain1", 10));
        assert!(store.is_complete("chain1", 5));

        // Fonte inexistente
        assert!(store.version_at("nope", 5).is_none());
        assert!(!store.is_complete("nope", 5));
        assert!(store.get_chain("nope").is_none());
    }

    #[test]
    fn save_and_load_dir_roundtrip() {
        let tmp_dir = std::env::temp_dir().join("tlb-dataset-test");
        let _ = fs::remove_dir_all(&tmp_dir);
        let dir = tmp_dir.to_str().unwrap();
        let mut store = DatasetStore::new();
        store.add_chain("src_a".to_string(), test_chain());

        store.save_to_dir(dir).expect("save deve ok");
        let loaded = DatasetStore::load_from_dir(dir).expect("load deve ok");
        assert!(loaded.get_chain("src_a").is_some());
        let loaded_store = loaded.get_chain("src_a").unwrap();
        assert_eq!(loaded_store.version_at(5).unwrap().value, "v1");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn load_from_missing_dir_returns_empty() {
        let store = DatasetStore::load_from_dir("/tmp/tlb-dataset-dir-inexistente-xyz").unwrap();
        assert!(store.get_chain("anything").is_none());
    }

    #[test]
    fn load_from_dir_errors_on_invalid_chain_and_ignores_others() {
        let dir = std::env::temp_dir().join(format!(
            "tlb-dataset-invalid-{}-{}",
            std::process::id(),
            "load_from_dir_errors_on_invalid_chain_and_ignores_others"
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Valid chain file.
        fs::write(
            dir.join("chain_ok.json"),
            r#"[{"release_time": 5, "valid_interval": {"Closed": {"lo": {"Finite": 0}, "hi": {"Finite": 10}}}, "value": "v"}]"#,
        )
        .unwrap();
        // Malformed chain file must surface as an error naming the file.
        fs::write(dir.join("chain_bad.json"), "not json").unwrap();

        let dir_str = dir.to_str().unwrap();
        let err = DatasetStore::load_from_dir(dir_str)
            .err()
            .expect("malformed chain file must return Err");
        assert!(
            err.contains("chain_bad.json"),
            "error should name the offending file, got: {}",
            err
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_from_dir_ignores_non_chain_files_and_subdirectories() {
        let dir = std::env::temp_dir().join(format!(
            "tlb-dataset-ignore-{}-{}",
            std::process::id(),
            "load_from_dir_ignores_non_chain_files_and_subdirectories"
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Valid chain file.
        fs::write(
            dir.join("chain_ok.json"),
            r#"[{"release_time": 5, "valid_interval": {"Closed": {"lo": {"Finite": 0}, "hi": {"Finite": 10}}}, "value": "v"}]"#,
        )
        .unwrap();
        // Valid JSON, but not named chain_<id>.json.
        fs::write(
            dir.join("other.json"),
            r#"[{"release_time": 5, "valid_interval": {"Closed": {"lo": {"Finite": 0}, "hi": {"Finite": 10}}}, "value": "v"}]"#,
        )
        .unwrap();
        // Non-JSON file in the directory.
        fs::write(dir.join("readme.txt"), "ignore me").unwrap();
        // Subdirectory named like a chain file must be ignored (not read).
        fs::create_dir_all(dir.join("chain_dir.json")).unwrap();

        let dir_str = dir.to_str().unwrap();
        let store = DatasetStore::load_from_dir(dir_str).unwrap();
        assert!(store.get_chain("ok").is_some());
        assert!(store.version_at("ok", 5).is_some());
        assert!(store.get_chain("other").is_none());
        assert!(store.get_chain("dir").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_to_dir_creates_missing_nested_directory() {
        let dir = std::env::temp_dir()
            .join(format!("tlb-dataset-nested-{}", std::process::id()))
            .join("a")
            .join("b");
        let parent = dir.parent().unwrap().parent().unwrap();
        let _ = fs::remove_dir_all(parent);

        let mut store = DatasetStore::new();
        store.add_chain("src_x".to_string(), test_chain());

        let dir_str = dir.to_str().unwrap();
        store.save_to_dir(dir_str).unwrap();
        assert!(dir.is_dir());
        assert!(dir.join("chain_src_x.json").is_file());

        let loaded = DatasetStore::load_from_dir(dir_str).unwrap();
        assert_eq!(loaded.version_at("src_x", 5).unwrap().value, "v1");

        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn default_store_is_empty() {
        let store = DatasetStore::default();
        assert!(store.get_chain("anything").is_none());
        assert!(!store.is_complete("anything", 0));
        assert!(store.version_at("anything", 0).is_none());
    }
}
