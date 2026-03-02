/// Generador de candidatos en orden secuencial mediante índice global.
/// Permite acceso O(1) al candidato número N sin generar los anteriores.
///
/// Cada índice se mapea a una cadena en la base del alfabeto dado,
/// equivalente a un número en base N escrito en el alfabeto.
pub struct IndexGenerator {
    alphabet: Vec<u8>,
    base: u64,
    min_len: usize,
    max_len: usize,
}

impl IndexGenerator {
    /// Crea un generador para un alfabeto y rango de longitudes dado.
    ///
    /// # Ejemplo
    /// ```
    /// let gen = IndexGenerator::new(b"0123456789", 4, 8);
    /// assert_eq!(gen.get(0), b"0000");
    /// ```
    pub fn new(alphabet: &[u8], min_len: usize, max_len: usize) -> Self {
        assert!(!alphabet.is_empty(), "El alfabeto no puede estar vacío");
        assert!(min_len <= max_len, "min_len debe ser <= max_len");

        Self {
            alphabet: alphabet.to_vec(),
            base: alphabet.len() as u64,
            min_len,
            max_len,
        }
    }

    /// Número total de candidatos en el keyspace.
    pub fn keyspace_size(&self) -> u128 {
        (self.min_len..=self.max_len)
            .map(|len| (self.base as u128).pow(len as u32))
            .sum()
    }

    /// Devuelve el candidato en la posición `index` del keyspace total.
    /// Retorna `None` si el índice supera el keyspace.
    pub fn get(&self, mut index: u64) -> Option<Vec<u8>> {
        // Determinar a qué longitud pertenece este índice
        for len in self.min_len..=self.max_len {
            let count = self.base.pow(len as u32);
            if index < count {
                return Some(self.encode(index, len));
            }
            index -= count;
        }
        None // índice fuera del keyspace
    }

    /// Genera un rango de candidatos [start, end) de forma eficiente.
    pub fn range(&self, start: u64, end: u64) -> impl Iterator<Item = Vec<u8>> + '_ {
        (start..end).filter_map(move |i| self.get(i))
    }

    fn encode(&self, mut index: u64, len: usize) -> Vec<u8> {
        let mut result = vec![self.alphabet[0]; len];
        for pos in (0..len).rev() {
            result[pos] = self.alphabet[(index % self.base) as usize];
            index /= self.base;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_index_generator_digits() {
        let gen = IndexGenerator::new(b"0123456789", 1, 1);
        assert_eq!(gen.get(0), Some(b"0".to_vec()));
        assert_eq!(gen.get(9), Some(b"9".to_vec()));
        assert_eq!(gen.get(10), None); // fuera del keyspace len=1
    }

    #[test]
    fn test_index_generator_two_digits() {
        let gen = IndexGenerator::new(b"ab", 2, 2);
        assert_eq!(gen.get(0), Some(b"aa".to_vec()));
        assert_eq!(gen.get(1), Some(b"ab".to_vec()));
        assert_eq!(gen.get(2), Some(b"ba".to_vec()));
        assert_eq!(gen.get(3), Some(b"bb".to_vec()));
        assert_eq!(gen.get(4), None);
    }

    #[test]
    fn test_keyspace_size() {
        let gen = IndexGenerator::new(b"ab", 1, 2);
        // 2^1 + 2^2 = 2 + 4 = 6
        assert_eq!(gen.keyspace_size(), 6);
    }

    #[test]
    fn test_range_consecutive() {
        let gen = IndexGenerator::new(b"abc", 1, 1);
        let candidates: Vec<_> = gen.range(0, 3).collect();
        assert_eq!(candidates, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
    }
}
