/// Opciones para inicializar una sesión Hashcat.
#[derive(Debug, Clone)]
pub struct HashcatOptions {
    pub hash_mode:      u32,
    pub attack_mode:    u32,   // 0=Straight, 3=BruteForce
    pub wordlist_path:  Option<String>,
    pub mask:           Option<String>,
    pub workload:       u8,    // 1=low, 2=default, 3=high, 4=nightmare
    pub opencl_devices: String,
    pub cpu_only:       bool,
}

impl Default for HashcatOptions {
    fn default() -> Self {
        Self {
            hash_mode:      0,
            attack_mode:    3,
            wordlist_path:  None,
            mask:           None,
            workload:       2,
            opencl_devices: "1".to_string(),
            cpu_only:       false,
        }
    }
}

impl HashcatOptions {
    pub fn for_bruteforce(hash_mode: u32, mask: &str) -> Self {
        Self {
            hash_mode,
            attack_mode: 3,
            mask: Some(mask.to_string()),
            ..Default::default()
        }
    }

    pub fn for_wordlist(hash_mode: u32, wordlist: &str) -> Self {
        Self {
            hash_mode,
            attack_mode: 0,
            wordlist_path: Some(wordlist.to_string()),
            ..Default::default()
        }
    }
}
