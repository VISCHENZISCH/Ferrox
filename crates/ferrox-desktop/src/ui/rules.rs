//! Page Règles : détections personnalisées du fichier TOML, état du chargement et aide
//! sur le format.

use super::widgets::{
    btn, caps, cell, code, divider, dot, empty_state, mono, panel, panel_flush, severity_chip,
    state_chip, vscroll, El, Kind, GAP, PAD_X,
};
use crate::app::{App, Message};
use crate::icons::{icon, Ico};
use crate::theme::{self, size, Pal, UI_BOLD};
use ferrox_core::detect::rules::{GroupBy, Source};
use iced::widget::{column, container, horizontal_space, row, text};
use iced::{Alignment, Length, Padding};

const EXAMPLE: &str = r#"[[rule]]
id = "script-download"
name = "Script téléchargé par un interpréteur"
severity = "high"        # low, medium, high, critical
source = "http"          # http, dns ou any
[rule.match]
user_agent = ["*powershell*", "curl/*"]
path = ["*.ps1", "*.sh"]

[[rule]]
id = "host-sweep"
name = "Balayage de nombreux sites"
severity = "medium"
[rule.threshold]         # N événements en W secondes
count = 150
window_s = 60
distinct = "host"        # valeurs différentes"#;

fn banner<'a>(app: &App, p: Pal) -> El<'a> {
    let info = app.engine.as_ref().map(|e| e.info());
    let (color, title, sub) = match (
        app.rules.as_ref().map_err(Clone::clone),
        info.as_ref().and_then(|i| i.rules_error.clone()),
    ) {
        (Err(e), _) | (_, Some(e)) => (
            p.danger,
            "Le fichier contient une erreur : les règles précédentes restent actives".to_string(),
            e,
        ),
        (Ok(r), None) => (
            p.ok,
            format!("{} règles actives sur {}", r.enabled(), r.rules.len()),
            if app.engine.is_some() {
                "Rechargées automatiquement quelques secondes après chaque enregistrement du fichier.".to_string()
            } else {
                "Le moteur est arrêté : les règles s'appliqueront à son démarrage.".to_string()
            },
        ),
    };
    container(
        row![
            container(dot(color, 8))
                .padding(6)
                .style(theme::tint(color, p)),
            column![
                text(title).size(size::BODY).font(UI_BOLD).color(p.text),
                text(sub).size(size::SMALL).color(p.muted),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([12, PAD_X]))
    .width(Length::Fill)
    .style(theme::card(p))
    .into()
}

pub fn view(app: &App, p: Pal) -> El<'_> {
    let path = app.rules_path();
    let toolbar = row![
        icon(Ico::File, 15.0, p.faint),
        mono(path.display().to_string(), size::SMALL, p.muted),
        horizontal_space(),
        btn(
            p,
            "Recharger",
            Some(Ico::Refresh),
            Kind::Ghost,
            Some(Message::ReloadRules)
        ),
        btn(
            p,
            "Ouvrir le fichier",
            Some(Ico::External),
            Kind::Ghost,
            Some(Message::OpenFolder(path.clone()))
        ),
        btn(
            p,
            "Dossier",
            None,
            Kind::Ghost,
            path.parent().map(|d| Message::OpenFolder(d.to_path_buf()))
        ),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let w = |px: f32| Length::Fixed(px);
    let mut table = column![container(
        row![
            cell(caps("État", p), w(96.0)),
            cell(caps("Règle", p), Length::FillPortion(4)),
            cell(caps("Gravité", p), w(96.0)),
            cell(caps("Source", p), w(64.0)),
            cell(caps("Déclenchement", p), Length::FillPortion(2)),
            cell(caps("Silence", p), w(64.0)),
        ]
        .spacing(10)
    )
    .padding(Padding::from([8, PAD_X]))];
    match &app.rules {
        Ok(set) if set.rules.is_empty() => {
            table = table.push(divider(p)).push(empty_state(
                p,
                Ico::Rules,
                "Aucune règle",
                "Ajoutez une section [[rule]] au fichier : l'aide à droite montre le format.",
            ));
        }
        Ok(set) => {
            for r in &set.rules {
                let d = &r.def;
                let trigger = match d.threshold {
                    None => "à chaque événement".to_string(),
                    Some(t) => {
                        let by = match t.group_by {
                            GroupBy::Client => "par client",
                            GroupBy::ClientHost => "par client et hôte",
                            GroupBy::Host => "par hôte",
                        };
                        let what = if t.distinct.is_some() {
                            "valeurs distinctes"
                        } else {
                            "événements"
                        };
                        format!("{} {what} en {} s, {by}", t.count, t.window_s)
                    }
                };
                let src = match d.source {
                    Source::Http => "web",
                    Source::Dns => "DNS",
                    Source::Any => "tous",
                };
                let silence = if d.cooldown_s >= 3600 {
                    format!("{} h", d.cooldown_s / 3600)
                } else {
                    format!("{} min", d.cooldown_s / 60)
                };
                table = table.push(divider(p)).push(
                    container(
                        row![
                            cell(
                                if d.enabled {
                                    state_chip(p, "Active", p.ok)
                                } else {
                                    state_chip(p, "Désactivée", p.faint)
                                },
                                w(96.0)
                            ),
                            cell(
                                column![
                                    text(d.name.clone())
                                        .size(size::BODY)
                                        .font(UI_BOLD)
                                        .color(p.text),
                                    mono(&d.id, size::CAPTION, p.faint),
                                    text(d.description.clone()).size(size::SMALL).color(p.muted),
                                ]
                                .spacing(2),
                                Length::FillPortion(4)
                            ),
                            cell(severity_chip(p, r.severity), w(96.0)),
                            cell(text(src).size(size::SMALL).color(p.muted), w(64.0)),
                            cell(
                                text(trigger).size(size::SMALL).color(p.muted),
                                Length::FillPortion(2)
                            ),
                            cell(mono(silence, size::SMALL, p.faint), w(64.0)),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                    )
                    .padding(Padding::from([9, PAD_X])),
                );
            }
        }
        Err(_) => {
            table = table.push(divider(p)).push(empty_state(
                p,
                Ico::Alert,
                "Fichier illisible",
                "Corrigez l'erreur indiquée ci-dessus puis enregistrez le fichier.",
            ));
        }
    }

    let help = panel(
        p,
        "Format",
        None,
        None,
        column![
            text("Toutes les conditions de [rule.match] doivent être vraies ; dans une liste, une valeur suffit. Les motifs acceptent * et ? et ignorent la casse. Un domaine sans joker couvre ses sous-domaines.")
                .size(size::SMALL)
                .color(p.muted),
            code(p, EXAMPLE),
            text("Conditions : host, path, user_agent, method, port, status, qtype, rcode, category, client (CIDR), action, min_bytes_up, min_bytes_down, min_qname_len.")
                .size(size::SMALL)
                .color(p.muted),
        ]
        .spacing(10)
        .into(),
    );

    column![
        toolbar,
        banner(app, p),
        row![
            container(vscroll(
                p,
                panel_flush(p, "Règles du fichier", None, None, table.into())
            ))
            .width(Length::FillPortion(3))
            .height(Length::Fill),
            container(vscroll(p, help))
                .width(Length::FillPortion(2))
                .height(Length::Fill),
        ]
        .spacing(GAP)
        .height(Length::Fill),
    ]
    .spacing(GAP)
    .height(Length::Fill)
    .into()
}
