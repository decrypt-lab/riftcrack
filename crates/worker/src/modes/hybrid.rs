use shared::types::{CrackResult, WorkChunk};
use wordgen::{mask_engine::MaskExpander, rule_engine::RuleEngine, wordlist_reader::WordlistReader};
use std::path::Path;

use crate::engine::WorkerEngine;

/// Modo híbrido: wordlist × mask × rules pipeline.
/// Genera candidatos combinando palabras de una wordlist con reglas de transformación.
pub struct HybridMode<'a> {
    engine: &'a dyn WorkerEngine,
}

impl<'a> HybridMode<'a> {
    pub fn new(engine: &'a dyn WorkerEngine) -> Self {
        Self { engine }
    }

    /// Ataca usando wordlist + reglas básicas.
    /// Si `wordlist_path` está vacío, usa un conjunto de palabras de muestra.
    pub fn attack(&self, chunk: &WorkChunk) -> CrackResult {
        let wordlist = if chunk.wordlist_url.is_empty() {
            default_words()
        } else {
            match WordlistReader::load_all(Path::new(&chunk.wordlist_url)) {
                Ok(words) => words,
                Err(e) => {
                    tracing::warn!("No se pudo cargar wordlist {}: {} — usando default", chunk.wordlist_url, e);
                    default_words()
                }
            }
        };

        let rule_engine = RuleEngine::new();
        let rules = default_rules();
        let mut tested = 0u64;

        for word in &wordlist {
            let base = word.as_bytes();

            // Probar la palabra base
            if self.engine.test_password(base, &chunk.archive_hash) {
                return found_result(chunk, word.clone(), tested + 1);
            }
            tested += 1;

            // Probar transformaciones
            for rule in &rules {
                if let Some(candidate) = rule_engine.apply(base, rule) {
                    if self.engine.test_password(&candidate, &chunk.archive_hash) {
                        let pw = String::from_utf8_lossy(&candidate).into_owned();
                        return found_result(chunk, pw, tested + 1);
                    }
                    tested += 1;
                }
            }
        }

        CrackResult {
            chunk_id:  chunk.chunk_id.clone(),
            session_id: chunk.session_id.clone(),
            found:     false,
            tested,
            ..Default::default()
        }
    }
}

fn found_result(chunk: &WorkChunk, password: String, tested: u64) -> CrackResult {
    CrackResult {
        chunk_id:  chunk.chunk_id.clone(),
        session_id: chunk.session_id.clone(),
        found:     true,
        password,
        tested,
        ..Default::default()
    }
}

fn default_words() -> Vec<String> {
    ["password", "123456", "admin", "letmein", "qwerty", "monkey", "dragon", "master"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn default_rules() -> Vec<wordgen::rule_engine::Rule> {
    use wordgen::rule_engine::Rule;
    vec![
        Rule::Capitalize,
        Rule::Uppercase,
        Rule::AppendChar(b'1'),
        Rule::AppendChar(b'!'),
        Rule::Reverse,
    ]
}
