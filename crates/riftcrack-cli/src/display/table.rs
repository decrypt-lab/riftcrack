use comfy_table::{presets::UTF8_FULL, Color, ContentArrangement, Table};
use owo_colors::OwoColorize;
use shared::types::{ArchiveInfo, SessionResult};

/// Imprime el resultado del ataque en una tabla formateada.
pub fn print_result(archive: &ArchiveInfo, result: &SessionResult) {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Campo", "Valor"]);

    table.add_row(vec!["Archivo", &archive.path]);
    table.add_row(vec!["Modo Hashcat", &archive.hashcat_mode.to_string()]);
    table.add_row(vec![
        "Candidatos probados",
        &result.total_tested.to_string(),
    ]);
    table.add_row(vec!["Tiempo (s)", &format!("{:.2}", result.elapsed_secs)]);
    table.add_row(vec![
        "Velocidad",
        &format!("{:.2} MH/s", result.speed_mhs),
    ]);

    if result.found {
        table.add_row(vec![
            "CONTRASEÑA ENCONTRADA",
            &result.password.bright_green().bold().to_string(),
        ]);
    } else {
        table.add_row(vec!["Resultado", &"No encontrada".red().to_string()]);
    }

    println!("{table}");
}

/// Imprime una lista de sesiones guardadas.
pub fn print_sessions(sessions: &[String]) {
    if sessions.is_empty() {
        println!("{}", "No hay sesiones guardadas.".yellow());
        return;
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["#", "Session ID"]);

    for (i, id) in sessions.iter().enumerate() {
        table.add_row(vec![(i + 1).to_string(), id.clone()]);
    }

    println!("{table}");
}
