/// Estado parseable de una sesión Hashcat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashcatStatus {
    Initializing,
    Running,
    Cracked,
    Exhausted,
    Aborted,
    Quit,
    Unknown(i32),
}

impl From<i32> for HashcatStatus {
    fn from(code: i32) -> Self {
        // Mapeo de HASHCAT_STATUS_* a enum
        match code {
            0 => Self::Initializing,
            1 => Self::Running,
            5 => Self::Cracked,
            6 => Self::Exhausted,
            7 => Self::Aborted,
            8 => Self::Quit,
            n => Self::Unknown(n),
        }
    }
}

impl HashcatStatus {
    pub fn is_cracked(&self) -> bool {
        matches!(self, Self::Cracked)
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Cracked | Self::Exhausted | Self::Aborted | Self::Quit
        )
    }
}
