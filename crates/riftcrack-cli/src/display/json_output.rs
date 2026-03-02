use serde::Serialize;
use shared::types::SessionResult;

/// Serializa un resultado en NDJSON para pipelines o integración CI.
pub fn emit<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let line = serde_json::to_string(value)?;
    println!("{line}");
    Ok(())
}

/// Emite el resultado final del crack en JSON.
pub fn emit_result(result: &SessionResult) -> anyhow::Result<()> {
    emit(result)
}
