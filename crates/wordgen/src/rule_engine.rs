/// Motor de reglas compatible con Hashcat.
/// Las reglas se aplican a una palabra base para generar candidatos derivados.
pub struct RuleEngine;

impl RuleEngine {
    pub fn new() -> Self {
        Self
    }

    /// Aplica una lista de reglas a una palabra base y devuelve los candidatos.
    pub fn apply_all(&self, word: &[u8], rules: &[Rule]) -> Vec<Vec<u8>> {
        rules
            .iter()
            .filter_map(|r| self.apply(word, r))
            .collect()
    }

    /// Aplica una regla individual. Devuelve `None` si la regla no aplica.
    pub fn apply(&self, word: &[u8], rule: &Rule) -> Option<Vec<u8>> {
        match rule {
            Rule::Noop             => Some(word.to_vec()),
            Rule::Lowercase        => Some(word.iter().map(|b| b.to_ascii_lowercase()).collect()),
            Rule::Uppercase        => Some(word.iter().map(|b| b.to_ascii_uppercase()).collect()),
            Rule::Capitalize       => capitalize(word),
            Rule::Reverse          => Some(word.iter().rev().copied().collect()),
            Rule::Duplicate        => { let mut v = word.to_vec(); v.extend_from_slice(word); Some(v) }
            Rule::Reflect          => { let mut v = word.to_vec(); v.extend(word.iter().rev()); Some(v) }
            Rule::AppendChar(c)    => { let mut v = word.to_vec(); v.push(*c); Some(v) }
            Rule::PrependChar(c)   => { let mut v = vec![*c]; v.extend_from_slice(word); Some(v) }
            Rule::DeleteFirst      => if word.is_empty() { None } else { Some(word[1..].to_vec()) }
            Rule::DeleteLast       => if word.is_empty() { None } else { Some(word[..word.len()-1].to_vec()) }
            Rule::Truncate(n)      => Some(word.iter().take(*n).copied().collect()),
            Rule::SwapCase         => Some(word.iter().map(|&b| {
                if b.is_ascii_uppercase() { b.to_ascii_lowercase() }
                else { b.to_ascii_uppercase() }
            }).collect()),
            Rule::ToggleAt(pos)    => toggle_at(word, *pos),
            Rule::ReplaceChar(a,b) => Some(word.iter().map(|&c| if c == *a { *b } else { c }).collect()),
            Rule::Rotate           => rotate(word),
        }
    }
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Reglas compatibles con el formato Hashcat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Noop,
    Lowercase,
    Uppercase,
    Capitalize,
    Reverse,
    Duplicate,
    Reflect,
    AppendChar(u8),
    PrependChar(u8),
    DeleteFirst,
    DeleteLast,
    Truncate(usize),
    SwapCase,
    ToggleAt(usize),
    ReplaceChar(u8, u8),
    Rotate,
}

fn capitalize(word: &[u8]) -> Option<Vec<u8>> {
    if word.is_empty() {
        return Some(vec![]);
    }
    let mut result = word.to_vec();
    result[0] = result[0].to_ascii_uppercase();
    for b in &mut result[1..] {
        *b = b.to_ascii_lowercase();
    }
    Some(result)
}

fn toggle_at(word: &[u8], pos: usize) -> Option<Vec<u8>> {
    if pos >= word.len() {
        return None;
    }
    let mut result = word.to_vec();
    let b = result[pos];
    result[pos] = if b.is_ascii_uppercase() {
        b.to_ascii_lowercase()
    } else {
        b.to_ascii_uppercase()
    };
    Some(result)
}

fn rotate(word: &[u8]) -> Option<Vec<u8>> {
    if word.is_empty() {
        return None;
    }
    let mut v = vec![word[word.len() - 1]];
    v.extend_from_slice(&word[..word.len() - 1]);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lowercase() {
        let e = RuleEngine::new();
        assert_eq!(e.apply(b"Hello", &Rule::Lowercase), Some(b"hello".to_vec()));
    }

    #[test]
    fn test_reverse() {
        let e = RuleEngine::new();
        assert_eq!(e.apply(b"abcd", &Rule::Reverse), Some(b"dcba".to_vec()));
    }

    #[test]
    fn test_append() {
        let e = RuleEngine::new();
        assert_eq!(e.apply(b"pass", &Rule::AppendChar(b'1')), Some(b"pass1".to_vec()));
    }

    #[test]
    fn test_capitalize() {
        let e = RuleEngine::new();
        assert_eq!(e.apply(b"hELLO", &Rule::Capitalize), Some(b"Hello".to_vec()));
    }
}
