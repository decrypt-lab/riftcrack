use indicatif::{MultiProgress, ProgressBar, ProgressStyle};

/// Wrapper alrededor de indicatif para barras con ETA.
pub struct ProgressUI {
    multi: MultiProgress,
}

impl ProgressUI {
    pub fn new() -> Self {
        Self {
            multi: MultiProgress::new(),
        }
    }

    /// Agrega una barra de progreso con el tamaño total del keyspace.
    pub fn add_bar(&self, total: u64) -> ProgressBar {
        let pb = self.multi.add(ProgressBar::new(total));
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.cyan} [{elapsed_precise}] [{bar:40.green/blue}] \
                 {pos}/{len} ({percent}%) ETA: {eta} | {per_sec}",
            )
            .unwrap()
            .progress_chars("=>-"),
        );
        pb
    }

    /// Barra sin límite (para modo distribución donde no conocemos total exacto).
    pub fn add_spinner(&self, msg: &str) -> ProgressBar {
        let pb = self.multi.add(ProgressBar::new_spinner());
        pb.set_style(
            ProgressStyle::with_template("{spinner:.cyan} {msg} ({elapsed_precise})")
                .unwrap(),
        );
        pb.set_message(msg.to_owned());
        pb
    }
}

impl Default for ProgressUI {
    fn default() -> Self {
        Self::new()
    }
}
