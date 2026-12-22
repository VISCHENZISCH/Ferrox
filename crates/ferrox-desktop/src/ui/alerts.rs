//! Page des alertes : liste filtrable par gravité à gauche, détail de l'alerte choisie à
//! droite, avec les actions utiles (bloquer la cible, voir le trafic du client).

use super::widgets::{
    btn, caps, divider, dot, empty_state, kv, mono, mono_wrap, ratio_bar, seg, severity_chip,
    vscroll, El, Kind, GAP, PAD_X,
};
use crate::app::{App, ExportFormat, ExportKind, Message};
use crate::fmt;
use crate::icons::Ico;
use crate::theme::{self, size, Pal, UI_BOLD, UI_HEAVY};
use ferrox_core::event::{Alert, AlertKind, Severity};
use iced::widget::{button, column, container, horizontal_space, row, text, Space};
use iced::{Alignment, Length, Padding};

const MAX_ROWS: usize = 300;

fn title(a: &Alert) -> String {
    a.rule_name
        .clone()
        .unwrap_or_else(|| a.kind.label().to_string())
}

fn list_row<'a>(app: &App, p: Pal, a: &Alert, selected: bool) -> El<'a> {
    let unread = a.id > app.alerts_cleared_at;
    button(
        row![
            container(Space::new(3, Length::Fill))
                .height(40)
                .style(theme::fill_round(p.severity(a.severity), 2.0)),
            column![
                row![
                    text(title(a))
                        .size(size::BODY)
                        .font(if unread { UI_HEAVY } else { UI_BOLD })
                        .color(p.text),
                    horizontal_space(),
                    if unread {
                        dot(p.accent_ink, 6)
                    } else {
                        Space::new(0, 0).into()
                    },
                    mono(fmt::ago(a.ts, app.now), size::CAPTION, p.faint),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    severity_chip(p, a.severity),
                    mono(
                        fmt::truncate(&format!("{} → {}", a.client, a.target), 70),
                        size::SMALL,
                        p.muted
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(5)
            .width(Length::Fill),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([9, PAD_X]))
    .width(Length::Fill)
    .on_press(Message::SelectAlert(a.id))
    .style(theme::btn_row(p, selected))
    .into()
}

fn detail<'a>(app: &App, p: Pal, a: &Alert) -> El<'a> {
    let blockable = a.target != "*" && a.kind != AlertKind::SuspiciousUserAgent;
    let mut facts = column![
        kv(
            p,
            "Type",
            text(a.kind.label()).size(size::SMALL).color(p.text).into()
        ),
        kv(
            p,
            "Heure",
            mono(
                format!("{} · {}", fmt::clock(a.ts), fmt::ago(a.ts, app.now)),
                size::SMALL,
                p.text
            )
            .into()
        ),
        kv(p, "Client", mono(a.client, size::SMALL, p.text).into()),
        kv(
            p,
            "Cible",
            mono_wrap(
                if a.target == "*" {
                    "plusieurs destinations".to_string()
                } else {
                    a.target.clone()
                },
                size::SMALL,
                p.text
            )
            .into()
        ),
    ]
    .spacing(10);
    if let Some(r) = &a.rule {
        facts = facts.push(kv(p, "Règle", mono(r, size::SMALL, p.accent_ink).into()));
    }
    if let Some(ua) = &a.user_agent {
        facts = facts.push(kv(
            p,
            "User-Agent",
            mono_wrap(ua, size::SMALL, p.text).into(),
        ));
    }
    facts = facts.push(kv(
        p,
        "Score",
        row![
            container(mono(
                format!("{:.0} %", a.score * 100.0),
                size::SMALL,
                p.text
            ))
            .width(44),
            ratio_bar(p, a.score, p.severity(a.severity)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into(),
    ));

    let mut actions = row![btn(
        p,
        "Voir le trafic du client",
        Some(Ico::Traffic),
        Kind::Ghost,
        Some(Message::ShowTraffic(a.client.to_string()))
    )]
    .spacing(8);
    if blockable {
        actions = actions.push(btn(
            p,
            "Bloquer la cible",
            Some(Ico::Filter),
            Kind::Danger,
            Some(Message::QuickBlock(a.target.clone())),
        ));
    }

    container(column![
        column![
            severity_chip(p, a.severity),
            text(title(a))
                .size(size::TITLE)
                .font(UI_HEAVY)
                .color(p.text),
            text(a.detail.clone()).size(size::BODY).color(p.muted),
        ]
        .spacing(8)
        .padding(Padding::from([16, PAD_X])),
        divider(p),
        container(facts).padding(Padding::from([14, PAD_X])),
        divider(p),
        container(actions).padding(Padding::from([12, PAD_X])),
    ])
    .width(Length::Fill)
    .style(theme::card(p))
    .into()
}

pub fn view(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let count = |sev: Severity| s.alerts.iter().filter(|a| a.severity == sev).count();
    let f = app.alert_severity;
    let mut segs = vec![(
        format!("Toutes  {}", s.alerts.len()),
        f.is_none(),
        Message::AlertSeverity(None),
    )];
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        segs.push((
            format!("{}  {}", sev.label(), count(sev)),
            f == Some(sev),
            Message::AlertSeverity(Some(sev)),
        ));
    }
    let has = !s.alerts.is_empty();
    let toolbar = row![
        seg(p, segs),
        horizontal_space(),
        btn(
            p,
            "Tout marquer comme lu",
            Some(Ico::Check),
            Kind::Ghost,
            has.then_some(Message::ClearAlerts)
        ),
        btn(
            p,
            "CSV",
            Some(Ico::Download),
            Kind::Ghost,
            has.then_some(Message::Export(ExportKind::Alerts, ExportFormat::Csv))
        ),
        btn(
            p,
            "JSON",
            Some(Ico::Download),
            Kind::Ghost,
            has.then_some(Message::Export(ExportKind::Alerts, ExportFormat::Json))
        ),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let list: Vec<&Alert> = s
        .alerts
        .iter()
        .rev()
        .filter(|a| f.is_none_or(|x| a.severity == x))
        .take(MAX_ROWS)
        .collect();
    let selected = app
        .selected_alert
        .and_then(|id| s.alerts.iter().find(|a| a.id == id))
        .or_else(|| list.first().copied());

    let list_panel: El = if list.is_empty() {
        container(empty_state(
            p,
            Ico::Shield,
            "Rien à signaler",
            "Balises C2, exfiltration, tunnels DNS et règles personnalisées apparaîtront ici.",
        ))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::card(p))
        .into()
    } else {
        let mut col = column![
            container(caps("Plus récentes en premier", p)).padding(Padding::from([9, PAD_X]))
        ];
        for a in &list {
            col = col.push(divider(p)).push(list_row(
                app,
                p,
                a,
                selected.is_some_and(|x| x.id == a.id),
            ));
        }
        container(vscroll(p, col))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::card(p))
            .into()
    };
    let detail_panel: El = match selected {
        Some(a) => detail(app, p, a),
        None => container(empty_state(
            p,
            Ico::Info,
            "Aucune alerte choisie",
            "Sélectionnez une alerte pour voir son détail.",
        ))
        .width(Length::Fill)
        .style(theme::card(p))
        .into(),
    };

    column![
        toolbar,
        row![
            container(list_panel)
                .width(Length::FillPortion(3))
                .height(Length::Fill),
            container(column![detail_panel])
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
