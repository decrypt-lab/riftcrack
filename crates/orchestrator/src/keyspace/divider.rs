/// Divide un keyspace total en rangos para N workers.
pub struct KeyspaceDivider {
    total:      u64,
    num_workers: usize,
}

impl KeyspaceDivider {
    pub fn new(total: u64, num_workers: usize) -> Self {
        assert!(num_workers > 0, "Se necesita al menos un worker");
        Self { total, num_workers }
    }

    /// Retorna los rangos `[start, end)` para cada worker.
    pub fn ranges(&self) -> Vec<(u64, u64)> {
        let chunk = self.total / self.num_workers as u64;
        (0..self.num_workers)
            .map(|i| {
                let start = i as u64 * chunk;
                let end = if i + 1 == self.num_workers {
                    self.total // el último worker toma el resto
                } else {
                    start + chunk
                };
                (start, end)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_divider_equal_split() {
        let div = KeyspaceDivider::new(100, 4);
        let ranges = div.ranges();
        assert_eq!(ranges.len(), 4);
        assert_eq!(ranges[0], (0, 25));
        assert_eq!(ranges[3], (75, 100));
    }

    #[test]
    fn test_divider_covers_all() {
        let total = 1_000_007u64;
        let div   = KeyspaceDivider::new(total, 7);
        let ranges = div.ranges();
        assert_eq!(ranges.last().unwrap().1, total);
    }
}
