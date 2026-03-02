/// Expande máscaras al estilo Hashcat: ?l ?u ?d ?s ?a y sets custom ?1..?4
///
/// Símbolos estándar:
/// - `?l` → letras minúsculas  (a-z)
/// - `?u` → letras mayúsculas  (A-Z)
/// - `?d` → dígitos            (0-9)
/// - `?s` → especiales         (espacio !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~)
/// - `?a` → todos los anteriores (?l?u?d?s)
/// - `?b` → bytes 0x00–0xFF

const LOWER: &[u8]   = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8]   = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8]  = b"0123456789";
const SPECIAL: &[u8] = b" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

pub struct MaskExpander {
    /// Conjuntos custom: ?1, ?2, ?3, ?4
    custom: [Vec<u8>; 4],
}

impl Default for MaskExpander {
    fn default() -> Self {
        Self {
            custom: [vec![], vec![], vec![], vec![]],
        }
    }
}

impl MaskExpander {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configura un conjunto custom (?1..?4).
    pub fn set_custom(&mut self, idx: usize, chars: &[u8]) {
        if idx < 4 {
            self.custom[idx] = chars.to_vec();
        }
    }

    /// Devuelve el alfabeto (slice de bytes) para un símbolo de máscara.
    pub fn charset_for(&self, symbol: char) -> anyhow::Result<Vec<u8>> {
        match symbol {
            'l' => Ok(LOWER.to_vec()),
            'u' => Ok(UPPER.to_vec()),
            'd' => Ok(DIGITS.to_vec()),
            's' => Ok(SPECIAL.to_vec()),
            'a' => {
                let mut all = Vec::with_capacity(95);
                all.extend_from_slice(LOWER);
                all.extend_from_slice(UPPER);
                all.extend_from_slice(DIGITS);
                all.extend_from_slice(SPECIAL);
                Ok(all)
            }
            'b' => Ok((0x00..=0xFF_u8).collect()),
            '1'..='4' => {
                let idx = (symbol as u8 - b'1') as usize;
                if self.custom[idx].is_empty() {
                    anyhow::bail!("Conjunto custom ?{} no configurado", symbol);
                }
                Ok(self.custom[idx].clone())
            }
            _ => anyhow::bail!("Símbolo de máscara desconocido: ?{}", symbol),
        }
    }

    /// Parsea una máscara y devuelve el vector de charsets por posición.
    /// Ejemplo: `?l?d?u` → [LOWER, DIGITS, UPPER]
    pub fn parse_mask(&self, mask: &str) -> anyhow::Result<Vec<Vec<u8>>> {
        let mut charsets = Vec::new();
        let mut chars = mask.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '?' {
                let next = chars.next().ok_or_else(|| anyhow::anyhow!("Máscara truncada"))?;
                charsets.push(self.charset_for(next)?);
            } else {
                charsets.push(vec![c as u8]);
            }
        }
        Ok(charsets)
    }

    /// Calcula el tamaño total del keyspace para una máscara dada.
    pub fn keyspace_size(&self, mask: &str) -> anyhow::Result<u128> {
        let charsets = self.parse_mask(mask)?;
        Ok(charsets.iter().map(|c| c.len() as u128).product())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mask_simple() {
        let exp = MaskExpander::new();
        let charsets = exp.parse_mask("?d?d").unwrap();
        assert_eq!(charsets.len(), 2);
        assert_eq!(charsets[0], DIGITS);
    }

    #[test]
    fn test_keyspace_size() {
        let exp = MaskExpander::new();
        // ?d?d = 10*10 = 100
        assert_eq!(exp.keyspace_size("?d?d").unwrap(), 100);
    }

    #[test]
    fn test_literal_chars() {
        let exp = MaskExpander::new();
        let charsets = exp.parse_mask("abc").unwrap();
        assert_eq!(charsets, vec![vec![b'a'], vec![b'b'], vec![b'c']]);
    }
}
