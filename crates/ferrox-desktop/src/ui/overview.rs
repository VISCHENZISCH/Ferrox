//! Vue d'ensemble : état des services, indicateurs, pouls du trafic, puis classements
//! et fils d'activité (alertes, blocages).

use super::chart::{Gauge, Pulse, Sparkline};
use super::widgets::{
    btn, caps, cell, divider, dot, empty_state, icon_btn, mono, panel_flush, ratio_bar,
    severity_chip, vdivider, vscroll, El, Kind, GAP, PAD_X,
};
use crate::app::{App, Message, Page};
use crate::fmt;
use crate::icons::{icon, Ico};
use crate::theme::{self, size, Pal, UI_BOLD, UI_HEAVY, UI_STRONG};
use ferrox_core::event::Action;
use iced::widget::{button, canvas, column, container, horizontal_space, row, text, Space};
use iced::{Alignment, Color, Length, Padding};

const ROWS: usize = 8;

/// Couleur de catégorie : neutre, sauf menaces.
pub fn category_color(p: Pal, cat: &str) -> Color {
    match cat {
        "malware" | "c2" | "botnet" | "ransomware" | "phishing" => p.danger,
        _ => p.muted,
    }
}

/// Un service du bandeau d'état.
fn service<'a>(p: Pal, label: &str, state: Color, value: String) -> El<'a> {
    container(
        column![
            text(label.to_string())
                .size(size::CAPTION)
                .font(UI_BOLD)
                .color(p.faint),
            row![
                dot(state, 7),
                text(value)
                    .size(size::SMALL)
                    .font(UI_BOLD)
                    .color(p.text)
                    .wrapping(iced::widget::text::Wrapping::None),
            ]
            .spacing(7)
            .align_y(Alignment::Center),
        ]
        .spacing(4),
    )
    .padding(Padding::from([10, PAD_X]))
    .width(Length::Fill)
    .clip(true)
    .into()
}

fn status_strip(app: &App, p: Pal) -> El<'_> {
    let running = app.engine.is_some();
    let info = app.engine.as_ref().map(|e| e.info());
    let addr = |prefix: &str| -> Option<String> {
        app.engine.as_ref().and_then(|e| {
            e.listeners
                .iter()
                .find(|(n, _)| n.starts_with(prefix))
                .map(|(_, a)| a.clone())
        })
    };
    let on_off = |a: Option<String>, off: &str| match a {
        Some(a) => (p.ok, a),
        None if running => (p.faint, off.to_string()),
        None => (p.faint, "arrêté".to_string()),
    };
    let (pc, pv) = on_off(addr("Proxy"), "désactivé");
    let (dc, dv) = on_off(addr("DNS"), "désactivé");
    let (ac, av) = on_off(addr("API"), "désactivée");
    let (tc, tv) = match &info {
        Some(i) if i.mitm => match i.ca_days_left {
            Some(d) if d < 30 => (p.warn, format!("CA expire dans {d} j")),
            _ => (p.inspect, "déchiffrement actif".to_string()),
        },
        _ => (p.faint, "tunnels seulement".to_string()),
    };
    let (lc, lv) = match info.as_ref().and_then(|i| i.lists_updated_ms) {
        Some(t) => {
            let age_h = (app.now - t) / 3_600_000;
            let c = if age_h > 48 { p.warn } else { p.ok };
            (
                c,
                format!(
                    "{} · {}",
                    fmt::count(app.filter_domains as u64),
                    fmt::ago(t, app.now)
                ),
            )
        }
        None => (p.warn, "à télécharger".to_string()),
    };
    let (rc, rv) = match &info {
        Some(i) if i.rules_error.is_some() => (p.danger, "fichier invalide".to_string()),
        Some(i) => (p.ok, format!("{} actives", i.rules_loaded)),
        None => (p.faint, "—".to_string()),
    };
    let items = [
        ("Proxy", pc, pv, Page::Settings),
        ("DNS", dc, dv, Page::Settings),
        ("Interception TLS", tc, tv, Page::Settings),
        ("Listes de blocage", lc, lv, Page::Filter),
        ("Règles de détection", rc, rv, Page::Rules),
        ("API et métriques", ac, av, Page::Settings),
    ];
    let mut r = row![].height(Length::Shrink);
    for (k, (label, c, v, to)) in items.into_iter().enumerate() {
        if k > 0 {
            r = r.push(container(vdivider(p)).height(52));
        }
        r = r.push(
            button(service(p, label, c, v))
                .padding(0)
                .width(Length::Fill)
                .on_press(Message::Nav(to))
                .style(theme::btn_row(p, false)),
        );
    }
    container(r)
        .width(Length::Fill)
        .clip(true)
        .style(theme::card(p))
        .into()
}

/// Somme des secondes par paquets de `k` (mini-courbes).
fn buckets(v: impl Iterator<Item = f32>, k: usize) -> Vec<f32> {
    let all: Vec<f32> = v.collect();
    all.chunks(k).map(|c| c.iter().sum()).collect()
}

fn kpi<'a>(
    p: Pal,
    label: &str,
    value: String,
    sub: String,
    spark: Vec<f32>,
    color: Color,
    to: Page,
) -> El<'a> {
    let (num, unit) = match value.rsplit_once(' ') {
        Some((n, u)) if !u.chars().all(|c| c.is_ascii_digit()) => {
            (n.to_string(), Some(u.to_string()))
        }
        _ => (value, None),
    };
    let mut figure = row![text(num)
        .size(size::DISPLAY)
        .font(UI_STRONG)
        .color(p.text)
        .wrapping(iced::widget::text::Wrapping::None)]
    .spacing(4)
    .align_y(Alignment::End);
    if let Some(u) = unit {
        figure = figure.push(
            container(text(u).size(size::BODY).font(UI_HEAVY).color(p.muted))
                .padding(Padding::ZERO.bottom(4)),
        );
    }
    button(
        column![
            row![
                text(label.to_string())
                    .size(size::SMALL)
                    .font(UI_BOLD)
                    .color(p.muted),
                horizontal_space(),
                icon(Ico::Arrow, 13.0, p.faint),
            ]
            .align_y(Alignment::Center),
            figure,
            text(sub)
                .size(size::CAPTION)
                .color(p.faint)
                .wrapping(iced::widget::text::Wrapping::None),
            canvas(Sparkline {
                values: spark,
                color
            })
            .width(Length::Fill)
            .height(28),
        ]
        .spacing(6),
    )
    .padding(Padding::from([14, PAD_X]))
    .width(Length::Fill)
    .on_press(Message::Nav(to))
    .style(theme::btn_row(p, false))
    .into()
}

fn kpis(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let t = s.totals;
    let sec = &s.series;
    let web = buckets(sec.iter().map(|x| x.requests as f32), 5);
    let dns = buckets(sec.iter().map(|x| x.dns as f32), 5);
    let blk = buckets(sec.iter().map(|x| x.blocked as f32), 5);
    let bytes = buckets(sec.iter().map(|x| (x.bytes_up + x.bytes_down) as f32), 5);
    let alerts = buckets(sec.iter().map(|x| x.alerts as f32), 5);
    let total = t.requests + t.dns_queries;
    let blocked = t.blocked + t.dns_blocked;
    let rate_pct = if total > 0 {
        blocked as f64 * 100.0 / total as f64
    } else {
        0.0
    };
    let cache_pct = if t.dns_queries > 0 {
        t.dns_cached as f64 * 100.0 / t.dns_queries as f64
    } else {
        0.0
    };
    let unseen = s
        .alerts
        .iter()
        .filter(|a| a.id > app.alerts_cleared_at)
        .count();
    let sev = s.alerts_by_severity;
    let cells = [
        kpi(
            p,
            "Requêtes web",
            fmt::count(t.requests),
            format!("{} actives en ce moment", t.active_connections),
            web,
            p.series,
            Page::Traffic,
        ),
        kpi(
            p,
            "Requêtes DNS",
            fmt::count(t.dns_queries),
            format!("{cache_pct:.0} % servies par le cache"),
            dns,
            p.muted,
            Page::Dns,
        ),
        kpi(
            p,
            "Blocages",
            fmt::count(blocked),
            format!("{rate_pct:.1} % du trafic").replace('.', ","),
            blk,
            p.danger,
            Page::Traffic,
        ),
        kpi(
            p,
            "Volume relayé",
            fmt::bytes(t.live_bytes_up + t.live_bytes_down),
            format!(
                "↑ {}   ↓ {}",
                fmt::bytes(t.live_bytes_up),
                fmt::bytes(t.live_bytes_down)
            ),
            bytes,
            p.inspect,
            Page::Traffic,
        ),
        kpi(
            p,
            "Alertes non lues",
            fmt::count(unseen as u64),
            format!("{} critiques · {} hautes", sev[3], sev[2]),
            alerts,
            p.crit,
            Page::Alerts,
        ),
    ];
    let mut r = row![];
    for (k, c) in cells.into_iter().enumerate() {
        if k > 0 {
            r = r.push(container(vdivider(p)).height(132));
        }
        r = r.push(c);
    }
    container(r)
        .width(Length::Fill)
        .clip(true)
        .style(theme::card(p))
        .into()
}

fn legend<'a>(p: Pal, color: Color, dashed: bool, label: &str) -> El<'a> {
    let sw: El = if dashed {
        row![
            container(Space::new(5, 2)).style(theme::fill(color)),
            container(Space::new(5, 2)).style(theme::fill(color)),
        ]
        .spacing(2)
        .into()
    } else {
        container(Space::new(12, 2))
            .style(theme::fill(color))
            .into()
    };
    row![
        sw,
        text(label.to_string()).size(size::CAPTION).color(p.muted)
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .into()
}

fn pulse(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let chart = canvas(Pulse {
        web: s.series.iter().map(|x| x.requests as f32).collect(),
        dns: s.series.iter().map(|x| x.dns as f32).collect(),
        blocked: s.series.iter().map(|x| x.blocked as f32).collect(),
        pal: p,
    })
    .width(Length::Fill)
    .height(Length::Fill);
    let legend = row![
        legend(p, p.series, false, "Web"),
        legend(p, p.muted, true, "DNS"),
        legend(p, p.danger, false, "Blocages"),
    ]
    .spacing(14)
    .align_y(Alignment::Center);
    panel_flush(
        p,
        "Pouls du trafic",
        Some("requêtes par seconde, 2 dernières minutes".into()),
        Some(legend.into()),
        container(chart)
            .padding(Padding::from([12, PAD_X]).bottom(10))
            .height(Length::Fill)
            .into(),
    )
}

fn throughput(app: &App, p: Pal) -> El<'_> {
    let scale = app.rate.scale();
    let gauge = canvas(Gauge {
        ratio: (app.rate.total() / scale) as f32,
        value: fmt::rate(app.rate.total()),
        caption: format!(
            "\u{2191} {}   \u{2193} {}",
            fmt::rate(app.rate.up),
            fmt::rate(app.rate.down)
        ),
        min_label: "0".into(),
        max_label: fmt::rate_round(scale),
        pal: p,
    })
    .width(Length::Fixed(250.0))
    .height(Length::Fixed(176.0));
    panel_flush(
        p,
        "Débit",
        Some("échelle sur la dernière minute".into()),
        None,
        container(gauge)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into(),
    )
}

fn header_row<'a>(cols: Vec<(El<'a>, Length)>) -> El<'a> {
    let mut r = row![].spacing(10).align_y(Alignment::Center);
    for (c, w) in cols {
        r = r.push(cell(c, w));
    }
    container(r).padding(Padding::from([7, PAD_X])).into()
}

fn domains(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let max = s.top_domains.first().map_or(1, |d| d.requests.max(1));
    let mut body = column![header_row(vec![
        (caps("Domaine", p).into(), Length::Fill),
        (caps("Requêtes", p).into(), Length::Fixed(140.0)),
        (caps("Volume", p).into(), Length::Fixed(70.0)),
        (Space::new(0, 0).into(), Length::Fixed(26.0)),
    ])];
    if s.top_domains.is_empty() {
        body = body.push(divider(p)).push(empty_state(
            p,
            Ico::Globe,
            "Pas encore de trafic",
            "Réglez le navigateur sur le proxy pour voir les domaines contactés.",
        ));
    }
    for d in s.top_domains.iter().take(ROWS) {
        let blocked = d.blocked > 0 && d.blocked == d.requests;
        body = body.push(divider(p)).push(
            container(
                row![
                    cell(
                        row![
                            if blocked {
                                icon(Ico::Close, 13.0, p.danger)
                            } else {
                                icon(Ico::Globe, 13.0, p.faint)
                            },
                            mono(
                                fmt::truncate(&d.domain, 40),
                                size::BODY,
                                if blocked { p.muted } else { p.text }
                            ),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        Length::Fill
                    ),
                    cell(
                        row![
                            container(mono(fmt::count(d.requests), size::SMALL, p.text)).width(44),
                            ratio_bar(
                                p,
                                d.requests as f32 / max as f32,
                                if blocked { p.danger } else { p.series }
                            ),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        Length::Fixed(140.0)
                    ),
                    cell(
                        mono(fmt::bytes(d.bytes), size::SMALL, p.muted),
                        Length::Fixed(70.0)
                    ),
                    if blocked {
                        El::from(Space::new(26, 26))
                    } else {
                        icon_btn(
                            p,
                            Ico::Filter,
                            p.faint,
                            Message::QuickBlock(d.domain.clone()),
                        )
                    },
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([5, PAD_X])),
        );
    }
    panel_flush(
        p,
        "Domaines les plus contactés",
        None,
        Some(btn(
            p,
            "Trafic",
            Some(Ico::Arrow),
            Kind::Text,
            Some(Message::Nav(Page::Traffic)),
        )),
        body.into(),
    )
}

fn clients(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let vol = |c: &ferrox_core::stats::ClientStat| c.bytes_up + c.bytes_down;
    let max = s.top_clients.iter().map(vol).max().unwrap_or(1).max(1);
    let mut body = column![header_row(vec![
        (caps("Client", p).into(), Length::Fill),
        (caps("Web", p).into(), Length::Fixed(56.0)),
        (caps("DNS", p).into(), Length::Fixed(56.0)),
        (caps("Volume", p).into(), Length::Fixed(140.0)),
        (caps("Alertes", p).into(), Length::Fixed(52.0)),
    ])];
    if s.top_clients.is_empty() {
        body = body.push(divider(p)).push(empty_state(
            p,
            Ico::Host,
            "Aucun client",
            "Les postes qui utilisent Ferrox apparaîtront ici.",
        ));
    }
    for c in s.top_clients.iter().take(ROWS) {
        body = body.push(divider(p)).push(
            container(
                row![
                    cell(
                        row![
                            icon(Ico::Host, 13.0, p.faint),
                            mono(c.client, size::BODY, p.text)
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        Length::Fill
                    ),
                    cell(
                        mono(fmt::count(c.requests), size::SMALL, p.muted),
                        Length::Fixed(56.0)
                    ),
                    cell(
                        mono(fmt::count(c.dns), size::SMALL, p.muted),
                        Length::Fixed(56.0)
                    ),
                    cell(
                        row![
                            container(mono(fmt::bytes(vol(c)), size::SMALL, p.text)).width(62),
                            ratio_bar(p, vol(c) as f32 / max as f32, p.inspect),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        Length::Fixed(140.0)
                    ),
                    cell(
                        if c.alerts > 0 {
                            mono(c.alerts, size::SMALL, p.danger)
                        } else {
                            mono("0", size::SMALL, p.faint)
                        },
                        Length::Fixed(52.0)
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([8, PAD_X])),
        );
    }
    panel_flush(
        p,
        "Clients",
        Some(format!("{} vus", s.top_clients.len())),
        None,
        body.into(),
    )
}

fn alerts_feed(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let mut body = column![];
    if s.alerts.is_empty() {
        body = body.push(empty_state(
            p,
            Ico::Shield,
            "Aucune alerte",
            "Le trafic observé est conforme aux règles.",
        ));
    }
    for (k, a) in s.alerts.iter().rev().take(ROWS).enumerate() {
        if k > 0 {
            body = body.push(divider(p));
        }
        let unread = a.id > app.alerts_cleared_at;
        let title = a
            .rule_name
            .clone()
            .unwrap_or_else(|| a.kind.label().to_string());
        body = body.push(
            button(
                row![
                    container(Space::new(3, Length::Fill))
                        .height(38)
                        .style(theme::fill_round(p.severity(a.severity), 2.0)),
                    column![
                        row![
                            text(title)
                                .size(size::BODY)
                                .font(if unread { UI_HEAVY } else { UI_BOLD })
                                .color(p.text),
                            horizontal_space(),
                            mono(fmt::clock(a.ts), size::CAPTION, p.faint),
                        ]
                        .align_y(Alignment::Center),
                        row![
                            severity_chip(p, a.severity),
                            mono(
                                fmt::truncate(&format!("{} → {}", a.client, a.target), 46),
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
            .style(theme::btn_row(p, false)),
        );
    }
    panel_flush(
        p,
        "Alertes récentes",
        Some(format!("{} au total", s.totals.alerts)),
        Some(btn(
            p,
            "Tout voir",
            Some(Ico::Arrow),
            Kind::Text,
            Some(Message::Nav(Page::Alerts)),
        )),
        body.into(),
    )
}

fn blocks_feed(app: &App, p: Pal) -> El<'_> {
    let s = &app.snap;
    let mut seen = std::collections::HashSet::new();
    let mut blocks: Vec<(i64, String, String, String, bool)> = s
        .recent_http
        .iter()
        .filter(|e| e.action == Action::Block)
        .map(|e| {
            (
                e.ts,
                e.host.clone(),
                e.reason.clone().unwrap_or_default(),
                e.category.clone().unwrap_or_default(),
                false,
            )
        })
        .chain(
            s.recent_dns
                .iter()
                .filter(|e| e.action == Action::Block)
                .map(|e| {
                    (
                        e.ts,
                        e.qname.clone(),
                        e.reason.clone().unwrap_or_default(),
                        e.category.clone().unwrap_or_default(),
                        true,
                    )
                }),
        )
        .collect();
    blocks.sort_by_key(|b| std::cmp::Reverse(b.0));
    blocks.retain(|b| seen.insert(b.1.clone()));
    let mut body = column![];
    if blocks.is_empty() {
        body = body.push(empty_state(
            p,
            Ico::Filter,
            "Aucun blocage",
            "Rien n'a été filtré depuis le démarrage.",
        ));
    }
    for (k, (ts, host, reason, cat, dns)) in blocks.iter().take(ROWS).enumerate() {
        if k > 0 {
            body = body.push(divider(p));
        }
        let cc = category_color(p, cat);
        body = body.push(
            container(
                row![
                    icon(if *dns { Ico::Dns } else { Ico::Traffic }, 14.0, p.faint),
                    column![
                        mono(fmt::truncate(host, 44), size::BODY, p.text),
                        text(fmt::truncate(reason, 60))
                            .size(size::SMALL)
                            .color(p.muted),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                    if cat.is_empty() {
                        El::from(Space::new(0, 0))
                    } else {
                        super::widgets::chip(p, cat, cc)
                    },
                    mono(fmt::clock(*ts), size::CAPTION, p.faint),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([8, PAD_X])),
        );
    }
    panel_flush(
        p,
        "Blocages récents",
        Some(format!("{} hôtes", blocks.len())),
        None,
        body.into(),
    )
}

pub fn view(app: &App, p: Pal) -> El<'_> {
    vscroll(
        p,
        column![
            status_strip(app, p),
            kpis(app, p),
            row![
                container(pulse(app, p)).width(Length::FillPortion(3)),
                container(throughput(app, p)).width(Length::Fixed(300.0)),
            ]
            .spacing(GAP)
            .height(264),
            row![
                container(domains(app, p)).width(Length::FillPortion(1)),
                container(clients(app, p)).width(Length::FillPortion(1)),
            ]
            .spacing(GAP),
            row![
                container(alerts_feed(app, p)).width(Length::FillPortion(1)),
                container(blocks_feed(app, p)).width(Length::FillPortion(1)),
            ]
            .spacing(GAP),
        ]
        .spacing(GAP)
        .padding(Padding::ZERO.right(8)),
    )
}
