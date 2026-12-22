//! Export des tableaux de l'interface en CSV ou JSON (FP-12).
//!
//! Les fichiers vont dans le dossier Téléchargements de l'utilisateur (le dossier de
//! données de Ferrox à défaut), nommés `ferrox-<tableau>-<date>.<ext>`.

use crate::app::{App, ExportFormat, ExportKind};
use std::fmt::Write as _;
use std::path::PathBuf;

/// Échappe un champ CSV (RFC 4180) et neutralise les formules de tableur.
fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

fn line(out: &mut String, fields: &[String]) {
    let row: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
    let _ = writeln!(out, "{}", row.join(","));
}

fn iso(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

fn target_dir(app: &App) -> PathBuf {
    directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(PathBuf::from))
        .unwrap_or_else(|| app.paths.data_dir.join("exports"))
}

/// Écrit le tableau demandé ; renvoie le chemin et le nombre de lignes.
pub fn write(app: &App, kind: ExportKind, fmt: ExportFormat) -> anyhow::Result<(PathBuf, usize)> {
    let s = &app.snap;
    let (name, body, n) = match (kind, fmt) {
        (ExportKind::Traffic, ExportFormat::Json) => (
            "trafic",
            serde_json::to_string_pretty(&s.recent_http)?,
            s.recent_http.len(),
        ),
        (ExportKind::Dns, ExportFormat::Json) => (
            "dns",
            serde_json::to_string_pretty(&s.recent_dns)?,
            s.recent_dns.len(),
        ),
        (ExportKind::Alerts, ExportFormat::Json) => (
            "alertes",
            serde_json::to_string_pretty(&s.alerts)?,
            s.alerts.len(),
        ),
        (ExportKind::Traffic, ExportFormat::Csv) => {
            let mut o = String::new();
            line(
                &mut o,
                &[
                    "horodatage",
                    "client",
                    "methode",
                    "schema",
                    "hote",
                    "port",
                    "chemin",
                    "statut",
                    "action",
                    "motif",
                    "categorie",
                    "octets_envoyes",
                    "octets_recus",
                    "duree_ms",
                    "user_agent",
                ]
                .map(String::from),
            );
            for e in &s.recent_http {
                line(
                    &mut o,
                    &[
                        iso(e.ts),
                        e.client.to_string(),
                        e.method.clone(),
                        e.scheme.as_str().into(),
                        e.host.clone(),
                        e.port.to_string(),
                        e.path.clone().unwrap_or_default(),
                        e.status.to_string(),
                        format!("{:?}", e.action).to_lowercase(),
                        e.reason.clone().unwrap_or_default(),
                        e.category.clone().unwrap_or_default(),
                        e.bytes_up.to_string(),
                        e.bytes_down.to_string(),
                        e.duration_ms.to_string(),
                        e.user_agent.clone().unwrap_or_default(),
                    ],
                );
            }
            ("trafic", o, s.recent_http.len())
        }
        (ExportKind::Dns, ExportFormat::Csv) => {
            let mut o = String::new();
            line(
                &mut o,
                &[
                    "horodatage",
                    "client",
                    "nom",
                    "type",
                    "reponse",
                    "reponses",
                    "latence_ms",
                    "cache",
                    "action",
                    "motif",
                    "categorie",
                ]
                .map(String::from),
            );
            for e in &s.recent_dns {
                line(
                    &mut o,
                    &[
                        iso(e.ts),
                        e.client.to_string(),
                        e.qname.clone(),
                        e.qtype.clone(),
                        e.rcode.clone(),
                        e.answers.to_string(),
                        e.latency_ms.to_string(),
                        e.cached.to_string(),
                        format!("{:?}", e.action).to_lowercase(),
                        e.reason.clone().unwrap_or_default(),
                        e.category.clone().unwrap_or_default(),
                    ],
                );
            }
            ("dns", o, s.recent_dns.len())
        }
        (ExportKind::Alerts, ExportFormat::Csv) => {
            let mut o = String::new();
            line(
                &mut o,
                &[
                    "horodatage",
                    "gravite",
                    "type",
                    "regle",
                    "client",
                    "cible",
                    "detail",
                    "score",
                    "user_agent",
                ]
                .map(String::from),
            );
            for a in &s.alerts {
                line(
                    &mut o,
                    &[
                        iso(a.ts),
                        a.severity.as_str().into(),
                        a.kind.as_str().into(),
                        a.rule.clone().unwrap_or_default(),
                        a.client.to_string(),
                        a.target.clone(),
                        a.detail.clone(),
                        format!("{:.2}", a.score),
                        a.user_agent.clone().unwrap_or_default(),
                    ],
                );
            }
            ("alertes", o, s.alerts.len())
        }
    };
    let dir = target_dir(app);
    std::fs::create_dir_all(&dir)?;
    let stamp = iso(ferrox_core::event::now_ms())
        .get(..19)
        .unwrap_or("")
        .replace(':', "-");
    let ext = match fmt {
        ExportFormat::Csv => "csv",
        ExportFormat::Json => "json",
    };
    let path = dir.join(format!("ferrox-{name}-{stamp}.{ext}"));
    std::fs::write(&path, body)?;
    Ok((path, n))
}

#[cfg(test)]
mod tests {
    use super::csv_field;

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_field("simple"), "simple");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("dit \"oui\""), "\"dit \"\"oui\"\"\"");
        // Pas d'exécution de formule à l'ouverture dans un tableur.
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
    }
}
