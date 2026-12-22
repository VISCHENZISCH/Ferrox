//! Structure générale : barre latérale, barre supérieure, pages, notification.

pub mod alerts;
pub mod chart;
pub mod filter;
pub mod history;
pub mod overview;
pub mod rules;
pub mod settings;
pub mod traffic;
pub mod widgets;

use crate::app::{App, Message, Page, ToastKind};
use crate::icons::{icon, Ico};
use crate::theme::{self, size, Pal, UI_BOLD, UI_HEAVY};
use iced::widget::{
    button, column, container, horizontal_space, row, stack, svg, text, tooltip, vertical_space,
    Space,
};
use iced::{Alignment, Length, Padding};
use widgets::{btn, divider, dot, vdivider, El, Kind};

/// Hauteur de la barre supérieure et de l'en-tête de la barre latérale.
pub const BAR_H: f32 = 52.0;
/// Marge extérieure du contenu.
pub const EDGE: u16 = 20;
/// Largeur de la barre latérale.
const SIDEBAR_W: f32 = 232.0;

struct NavItem {
    page: Page,
    ico: Ico,
    label: &'static str,
}

const GROUPS: [(&str, &[NavItem]); 3] = [
    (
        "Surveillance",
        &[
            NavItem {
                page: Page::Overview,
                ico: Ico::Overview,
                label: "Vue d'ensemble",
            },
            NavItem {
                page: Page::Traffic,
                ico: Ico::Traffic,
                label: "Trafic web",
            },
            NavItem {
                page: Page::Dns,
                ico: Ico::Dns,
                label: "DNS",
            },
            NavItem {
                page: Page::Alerts,
                ico: Ico::Alert,
                label: "Alertes",
            },
        ],
    ),
    (
        "Analyse",
        &[
            NavItem {
                page: Page::History,
                ico: Ico::History,
                label: "Historique",
            },
            NavItem {
                page: Page::Rules,
                ico: Ico::Rules,
                label: "Règles",
            },
        ],
    ),
    (
        "Configuration",
        &[
            NavItem {
                page: Page::Filter,
                ico: Ico::Filter,
                label: "Filtrage",
            },
            NavItem {
                page: Page::Settings,
                ico: Ico::Settings,
                label: "Paramètres",
            },
        ],
    ),
];

fn page_title(page: Page) -> (&'static str, &'static str) {
    match page {
        Page::Overview => ("Vue d'ensemble", "Ce qui traverse le réseau, en direct"),
        Page::Traffic => ("Trafic web", "Requêtes HTTP et HTTPS vues par le proxy"),
        Page::Dns => ("DNS", "Requêtes de noms reçues par le résolveur"),
        Page::Alerts => ("Alertes", "Comportements suspects détectés"),
        Page::History => ("Historique", "Activité et alertes conservées sur disque"),
        Page::Rules => ("Règles", "Détections personnalisées décrites en TOML"),
        Page::Filter => (
            "Filtrage",
            "Listes, catégories, exceptions et types de fichiers",
        ),
        Page::Settings => ("Paramètres", "Écoute, interception, journaux et API"),
    }
}

pub fn view(app: &App) -> El<'_> {
    let p = app.pal();

    let page: El = match app.page {
        Page::Overview => overview::view(app, p),
        Page::Traffic => traffic::http_view(app, p),
        Page::Dns => traffic::dns_view(app, p),
        Page::Alerts => alerts::view(app, p),
        Page::History => history::view(app, p),
        Page::Rules => rules::view(app, p),
        Page::Filter => filter::view(app, p),
        Page::Settings => settings::view(app, p),
    };

    let main = column![
        topbar(app, p),
        divider(p),
        container(page)
            .padding(Padding::from([EDGE - 4, EDGE]).bottom(EDGE))
            .width(Length::Fill)
            .height(Length::Fill)
    ]
    .width(Length::Fill)
    .height(Length::Fill);

    let base = container(row![sidebar(app, p), vdivider(p), main])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::page_bg(p));

    match &app.toast {
        Some(t) => {
            let color = match t.kind {
                ToastKind::Ok => p.ok,
                ToastKind::Error => p.danger,
                ToastKind::Info => p.accent_ink,
            };
            let mut r = row![
                dot(color, 8),
                text(t.text.clone())
                    .size(size::BODY)
                    .font(UI_BOLD)
                    .color(p.text),
            ]
            .spacing(12)
            .align_y(Alignment::Center);
            if let Some(path) = &t.open {
                r = r.push(btn(
                    p,
                    "Ouvrir",
                    Some(Ico::External),
                    Kind::Ghost,
                    Some(Message::OpenFolder(path.clone())),
                ));
            }
            let toast = container(r)
                .padding(Padding::from([10, 16]))
                .max_width(720)
                .style(theme::toast(p));
            stack![
                base,
                container(toast)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .padding(24)
                    .align_right(Length::Fill)
                    .align_bottom(Length::Fill)
            ]
            .into()
        }
        None => base.into(),
    }
}

/// Indicateur de fraîcheur : « En direct » (vert), « En pause » (orange),
/// « Données figées » si l'instantané a plus de 3 s, « Arrêté » sans moteur.
fn live_indicator(app: &App, p: Pal) -> El<'_> {
    let (label, sub, color) = match (&app.engine, app.paused, app.staleness()) {
        (None, _, _) => ("Moteur arrêté", String::new(), p.faint),
        (Some(_), true, _) => ("En pause", "Ctrl+P pour reprendre".to_string(), p.warn),
        (Some(_), false, Some(age)) if age > 3.0 => {
            ("Données figées", format!("depuis {age:.0} s"), p.warn)
        }
        (Some(_), false, _) => ("En direct", String::new(), p.ok),
    };
    let mut r = row![
        container(dot(color, 7))
            .padding(4)
            .style(theme::tint(color, p)),
        text(label).size(size::SMALL).font(UI_BOLD).color(p.text),
    ]
    .spacing(6)
    .align_y(Alignment::Center);
    if !sub.is_empty() {
        r = r.push(text(sub).size(size::SMALL).color(p.faint));
    }
    let b = button(r)
        .padding(Padding::from([5, 8]))
        .style(theme::btn_text(p));
    if app.engine.is_some() {
        b.on_press(Message::TogglePause).into()
    } else {
        b.into()
    }
}

/// Barre supérieure : titre de la page à gauche, état et actions à droite.
fn topbar(app: &App, p: Pal) -> El<'_> {
    let (title, sub) = page_title(app.page);
    let search = widgets::search_box(
        p,
        "Rechercher un hôte, un client, une URL",
        &app.search,
        Message::Search,
        Some(Message::SubmitSearch),
        300.0,
    );
    let theme_btn = tooltip(
        button(icon(
            if app.dark { Ico::Sun } else { Ico::Moon },
            16.0,
            p.muted,
        ))
        .padding(7)
        .on_press(Message::ToggleTheme)
        .style(theme::btn_icon(p)),
        container(
            text(if app.dark {
                "Thème clair (Ctrl+T)"
            } else {
                "Thème sombre (Ctrl+T)"
            })
            .size(size::CAPTION)
            .color(p.on_ink),
        )
        .padding(Padding::from([4, 8]))
        .style(theme::tooltip_box(p)),
        tooltip::Position::Bottom,
    );
    let engine_btn = if app.engine.is_some() {
        btn(
            p,
            "Arrêter",
            Some(Ico::Stop),
            Kind::Ghost,
            Some(Message::StopEngine),
        )
    } else {
        btn(
            p,
            "Démarrer le moteur",
            Some(Ico::Play),
            Kind::Primary,
            Some(Message::StartEngine),
        )
    };
    container(
        row![
            text(title).size(size::TITLE).font(UI_HEAVY).color(p.text),
            text(sub).size(size::SMALL).color(p.faint),
            horizontal_space(),
            live_indicator(app, p),
            search,
            theme_btn,
            engine_btn,
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([0, EDGE]))
    .height(Length::Fixed(BAR_H))
    .center_y(Length::Fixed(BAR_H))
    .into()
}

fn nav_item<'a>(p: Pal, it: &NavItem, badge: Option<String>, active: bool) -> El<'a> {
    let mut r = row![
        icon(it.ico, 16.0, if active { p.accent_ink } else { p.muted }),
        text(it.label)
            .size(size::BODY)
            .font(if active { UI_HEAVY } else { UI_BOLD })
            .color(if active { p.text } else { p.muted }),
        horizontal_space(),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if let Some(b) = badge {
        r = r.push(
            container(
                text(b)
                    .size(size::CAPTION)
                    .font(UI_HEAVY)
                    .color(p.on_accent),
            )
            .padding(Padding::from([0, 6]))
            .style(theme::fill_round(p.accent, 8.0)),
        );
    }
    button(r)
        .width(Length::Fill)
        .padding(Padding::from([6, 10]))
        .on_press(Message::Nav(it.page))
        .style(theme::btn_nav(p, active))
        .into()
}

fn sidebar(app: &App, p: Pal) -> El<'_> {
    let logo = container(
        row![
            svg(app.brand().mark.clone()).width(24).height(24),
            text("Ferrox")
                .size(size::HEADING + 1)
                .font(UI_HEAVY)
                .color(p.text),
            text(env!("CARGO_PKG_VERSION"))
                .size(size::CAPTION)
                .color(p.faint),
        ]
        .spacing(9)
        .align_y(Alignment::Center),
    )
    .height(Length::Fixed(BAR_H))
    .center_y(Length::Fixed(BAR_H))
    .padding(Padding::from([0, 10]));

    let unseen = app
        .snap
        .alerts
        .iter()
        .filter(|a| a.id > app.alerts_cleared_at)
        .count();

    let mut nav = column![].spacing(18);
    for (group, items) in GROUPS {
        let mut g =
            column![
                container(text(group).size(size::CAPTION).font(UI_BOLD).color(p.faint))
                    .padding(Padding::from([0, 10]).bottom(4))
            ]
            .spacing(1);
        for it in items {
            let badge =
                (it.page == Page::Alerts && unseen > 0).then(|| unseen.min(999).to_string());
            g = g.push(nav_item(p, it, badge, app.page == it.page));
        }
        nav = nav.push(g);
    }

    // Pied : état du moteur et points d'écoute.
    let (state, color) = match (&app.engine, &app.engine_error) {
        (Some(_), _) => ("Moteur actif", p.ok),
        (None, Some(_)) => ("Erreur au démarrage", p.danger),
        (None, None) => ("Moteur arrêté", p.faint),
    };
    let mut foot = column![row![
        dot(color, 8),
        text(state).size(size::SMALL).font(UI_HEAVY).color(p.text),
        horizontal_space(),
        text(if app.engine.is_some() {
            crate::fmt::uptime(app.snap.uptime_s)
        } else {
            String::new()
        })
        .size(size::CAPTION)
        .color(p.faint),
    ]
    .spacing(8)
    .align_y(Alignment::Center)]
    .spacing(6);
    if let Some(e) = &app.engine {
        for (name, addr) in &e.listeners {
            let short = name
                .replace("Proxy explicite", "Proxy")
                .replace("DNS UDP/TCP", "DNS")
                .replace("API et métriques", "API")
                .replace("Transparent ", "Transp. ");
            foot = foot.push(
                row![
                    text(short).size(size::CAPTION).color(p.muted),
                    horizontal_space(),
                    widgets::mono(addr, size::CAPTION, p.muted),
                ]
                .align_y(Alignment::Center),
            );
        }
    } else if let Some(e) = &app.engine_error {
        foot = foot.push(
            text(crate::fmt::truncate(e, 90))
                .size(size::CAPTION)
                .color(p.danger),
        );
    }

    container(
        column![
            logo,
            Space::with_height(8),
            nav,
            vertical_space(),
            container(foot)
                .padding(Padding::from([10, 12]))
                .width(Length::Fill)
                .style(theme::card(p)),
        ]
        .padding(Padding::from([0, 12]).bottom(14)),
    )
    .width(Length::Fixed(SIDEBAR_W))
    .height(Length::Fill)
    .style(theme::page_bg(p))
    .into()
}
