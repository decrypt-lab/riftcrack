use std::{
    io::{BufRead, BufReader},
    path::Path,
};
use tokio::io::{AsyncBufReadExt, BufReader as TokioBufReader};

/// Lector de wordlists con soporte para lectura asíncrona y síncrona.
pub struct WordlistReader;

impl WordlistReader {
    /// Lee una wordlist y devuelve todas las palabras como `Vec<String>` (carga en memoria).
    /// Para archivos grandes, preferir `stream_lines`.
    pub fn load_all(path: &Path) -> anyhow::Result<Vec<String>> {
        let file = std::fs::File::open(path)
            .map_err(|e| anyhow::anyhow!("No se puede abrir wordlist {}: {}", path.display(), e))?;
        let reader = BufReader::new(file);
        let words = reader
            .lines()
            .filter_map(|l| l.ok().filter(|s| !s.is_empty()))
            .collect();
        Ok(words)
    }

    /// Itera sobre las líneas de una wordlist de forma síncrona.
    pub fn iter_lines(path: &Path) -> anyhow::Result<impl Iterator<Item = String>> {
        let file = std::fs::File::open(path)
            .map_err(|e| anyhow::anyhow!("No se puede abrir wordlist {}: {}", path.display(), e))?;
        let reader = BufReader::new(file);
        Ok(reader
            .lines()
            .filter_map(|l| l.ok().filter(|s| !s.is_empty())))
    }

    /// Lee líneas de forma asíncrona con Tokio.
    pub async fn stream_async(path: &Path) -> anyhow::Result<Vec<String>> {
        let file = tokio::fs::File::open(path).await
            .map_err(|e| anyhow::anyhow!("No se puede abrir wordlist {}: {}", path.display(), e))?;
        let mut reader = TokioBufReader::new(file);
        let mut words = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\n', '\r']).to_string();
            if !trimmed.is_empty() {
                words.push(trimmed);
            }
        }
        Ok(words)
    }
}
