use raw_cpuid::CpuId;

/// Capacidades detectadas del CPU en runtime.
#[derive(Debug, Clone)]
pub struct CpuCapabilities {
    pub physical_cores: usize,
    pub logical_cores:  usize,
    pub l3_cache_kb:    u32,
    pub has_aes_ni:     bool,
    pub has_avx2:       bool,
    pub has_avx512f:    bool,
    pub has_sse42:      bool,
    pub model_name:     String,
}

/// Detecta las capacidades del CPU usando CPUID.
pub fn probe_cpu() -> CpuCapabilities {
    let cpuid = CpuId::new();

    let feats = cpuid.get_feature_info();
    let ext   = cpuid.get_extended_feature_info();

    let has_aes_ni  = feats.as_ref().map(|f| f.has_aesni()).unwrap_or(false);
    let has_sse42   = feats.as_ref().map(|f| f.has_sse42()).unwrap_or(false);
    let has_avx2    = ext.as_ref().map(|f| f.has_avx2()).unwrap_or(false);
    let has_avx512f = ext.as_ref().map(|f| f.has_avx512f()).unwrap_or(false);

    let l3_kb = cpuid
        .get_l3_cache_and_topology_info()
        .map(|info| info.cache_size() as u32)
        .unwrap_or(0);

    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let model_name = cpuid
        .get_processor_brand_string()
        .map(|b| b.as_str().trim().to_string())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    CpuCapabilities {
        physical_cores: logical_cores / 2,
        logical_cores,
        l3_cache_kb: l3_kb,
        has_aes_ni,
        has_avx2,
        has_avx512f,
        has_sse42,
        model_name,
    }
}

/// Calcula el batch_size óptimo para no saturar la caché L1d.
pub fn optimal_batch_size(l3_cache_kb: u32, candidate_size_bytes: usize) -> usize {
    let l1_bytes = 32 * 1024 / 2; // usar mitad de L1d típica (32KB)
    let from_cache = l1_bytes / candidate_size_bytes.max(1);
    from_cache.next_power_of_two().clamp(64, 8192)
}
