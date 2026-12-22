//! Page Historique : activité et alertes conservées dans SQLite, sur 1 h à 30 jours.

use super::chart::StackedBars;
use super::widgets::{
    btn, caps, cell, divider, empty_state, mono, panel_flush, seg, severity_chip, vdivider,
    vscroll, El, Kind, GAP, PAD_X,
};
use crate::app::{App, Message, Range};
use crate::fmt;
use crate::icons::Ico;
use crate::theme::{self, size, Pal, UI_BOLD, UI_STRONG};
use iced::widget::{canvas, column, container, horizontal_space, row, text};
use iced::{Alignment, Length, Padding};

fn figure<'a>(p: Pal, label: &str, value: String, sub: String) -> El<'a> {
    container(
        column![
            text(label.to_string())
                .size(size::SMALL)
                .font(UI_BOLD)
                .color(p.muted),
            text(value)
                .size(size::DISPLAY - 4)
                .font(UI_STRONG)
                .color(p.text),
            text(sub).size(size::CAPTION).color(p.faint),
        ]
        .spacing(4),
    )
    .padding(Padding::from([12, PAD_X]))
    .width(Length::Fill)
    .into()
}

pub fn view(app: &App, p: Pal) -> El<'_> {
    let ranges: Vec<_> = Range::ALL
        .iter()
        .map(|r| {
            (
                r.label().to_string(),
                app.range == *r,
                Message::HistoryRange(*r),
            )
        })
        .collect();
    let toolbar = row![
        seg(p, ranges),
        text(if app.history_loading {
            "Lecture…"
        } else {
            ""
        })
        .size(size::SMALL)
        .color(p.faint),
        horizontal_space(),
        mono(
            app.history_path().display().to_string(),
            size::CAPTION,
            p.faint
        ),
        btn(
            p,
            "Actualiser",
            Some(Ico::Refresh),
            Kind::Ghost,
            Some(Message::HistoryRange(app.range))
        ),
        btn(
            p,
            "Ouvrir le dossier",
            Some(Ico::External),
            Kind::Ghost,
            Some(Message::OpenFolder(app.paths.data_dir.clone()))
        ),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let Some(h) = &app.history else {
        let msg = app
            .history_error
            .clone()
            .unwrap_or_else(|| "Lecture de l'historique…".into());
        return column![
            toolbar,
            container(empty_state(
                p,
                Ico::History,
                "Historique indisponible",
                &msg
            ))
            .width(Length::Fill)
            .style(theme::card(p)),
        ]
        .spacing(GAP)
        .into();
    };

    let t = h.totals.totals;
    let sev = h.totals.alerts_by_severity;
    let pct = |a: u64, b: u64| {
        if b > 0 {
            format!("{:.1} %", a as f64 * 100.0 / b as f64).replace('.', ",")
        } else {
            "0 %".into()
        }
    };
    let figures = row![
        figure(
            p,
            "Requêtes web",
            fmt::count(t.requests),
            format!("{} bloquées", pct(t.blocked, t.requests))
        ),
        container(vdivider(p)).height(84),
        figure(
            p,
            "Requêtes DNS",
            fmt::count(t.dns),
            format!("{} bloquées", pct(t.dns_blocked, t.dns))
        ),
        container(vdivider(p)).height(84),
        figure(
            p,
            "Volume relayé",
            fmt::bytes(t.bytes_up + t.bytes_down),
            format!(
                "↑ {}  ↓ {}",
                fmt::bytes(t.bytes_up),
                fmt::bytes(t.bytes_down)
            )
        ),
        container(vdivider(p)).height(84),
        figure(
            p,
            "Alertes",
            fmt::count(sev.iter().sum()),
            format!(
                "{} critiques · {} hautes · {} moyennes",
                sev[3], sev[2], sev[1]
            )
        ),
    ];

    let labels: Vec<String> = h
        .series
        .iter()
        .map(|m| {
            let ms = m.t * 60_000;
            match app.range {
                Range::Hour | Range::Day => fmt::hm(ms),
                Range::Week => fmt::stamp(ms),
                Range::Month => fmt::day(ms),
            }
        })
        .collect();
    let every = match app.range {
        Range::Hour => 10,
        Range::Day => 6,
        Range::Week => 4,
        Range::Month => 5,
    };
    let unit = match app.range {
        Range::Hour => "par minute",
        Range::Day => "par 30 min",
        Range::Week => "par 6 h",
        Range::Month => "par jour",
    };
    let web = canvas(StackedBars {
        allowed: h
            .series
            .iter()
            .map(|m| m.requests.saturating_sub(m.blocked) as f32)
            .collect(),
        blocked: h.series.iter().map(|m| m.blocked as f32).collect(),
        labels: labels.clone(),
        every,
        unit: "requêtes",
        pal: p,
    })
    .width(Length::Fill)
    .height(Length::Fill);
    let dns = canvas(StackedBars {
        allowed: h
            .series
            .iter()
            .map(|m| m.dns.saturating_sub(m.dns_blocked) as f32)
            .collect(),
        blocked: h.series.iter().map(|m| m.dns_blocked as f32).collect(),
        labels,
        every,
        unit: "requêtes",
        pal: p,
    })
    .width(Length::Fill)
    .height(Length::Fill);

    let mut alerts = column![container(
        row![
            cell(caps("Date", p), Length::Fixed(96.0)),
            cell(caps("Gravité", p), Length::Fixed(96.0)),
            cell(caps("Alerte", p), Length::FillPortion(2)),
            cell(caps("Client", p), Length::Fixed(130.0)),
            cell(caps("Cible", p), Length::FillPortion(2)),
        ]
        .spacing(10)
    )
    .padding(Padding::from([8, PAD_X]))];
    if h.alerts.is_empty() {
        alerts = alerts.push(divider(p)).push(empty_state(
            p,
            Ico::Shield,
            "Aucune alerte sur la période",
            "Choisissez une période plus longue pour remonter plus loin.",
        ));
    }
    for a in h.alerts.iter().take(200) {
        alerts = alerts.push(divider(p)).push(
            container(
                row![
                    cell(
                        mono(fmt::stamp(a.ts), size::SMALL, p.muted),
                        Length::Fixed(96.0)
                    ),
                    cell(severity_chip(p, a.severity), Length::Fixed(96.0)),
                    cell(
                        column![
                            text(
                                a.rule_name
                                    .clone()
                                    .unwrap_or_else(|| a.kind.label().to_string())
                            )
                            .size(size::BODY)
                            .font(UI_BOLD)
                            .color(p.text),
                            text(fmt::truncate(&a.detail, 80))
                                .size(size::SMALL)
                                .color(p.muted),
                        ]
                        .spacing(2),
                        Length::FillPortion(2)
                    ),
                    cell(mono(&a.client, size::SMALL, p.text), Length::Fixed(130.0)),
                    cell(
                        mono(fmt::truncate(&a.target, 48), size::SMALL, p.muted),
                        Length::FillPortion(2)
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([7, PAD_X])),
        );
    }

    let chart_panel = |title: &str, c: El<'static>| {
        panel_flush(
            p,
            title,
            Some(unit.to_string()),
            None,
            container(c)
                .padding(Padding::from([12, PAD_X]).bottom(10))
                .height(Length::Fill)
                .into(),
        )
    };

    column![
        toolbar,
        vscroll(
            p,
            column![
                container(figures).width(Length::Fill).style(theme::card(p)),
                row![
                    container(chart_panel("Trafic web", web.into())).width(Length::FillPortion(1)),
                    container(chart_panel("DNS", dns.into())).width(Length::FillPortion(1)),
                ]
                .spacing(GAP)
                .height(250),
                panel_flush(
                    p,
                    "Alertes conservées",
                    Some(format!("{} sur la période", h.alerts.len())),
                    None,
                    alerts.into()
                ),
            ]
            .spacing(GAP)
            .padding(Padding::ZERO.right(8))
        ),
    ]
    .spacing(GAP)
    .height(Length::Fill)
    .into()
}
