//! Composants d'interface Ferrox.

use crate::app::Message;
use crate::icons::{icon, Ico};
use crate::theme::{self, size, Pal, CODE, MONO, UI, UI_BOLD, UI_HEAVY};
use ferrox_core::event::Severity;
use iced::widget::{
    button, column, container, horizontal_space, row, scrollable, text, text_input, toggler, Space,
};
use iced::{Alignment, Color, Element, Length, Padding};

pub type El<'a> = Element<'a, Message>;

/// Espacement entre panneaux (grille de 4 px).
pub const GAP: u16 = 12;
/// Marge intérieure horizontale des panneaux.
pub const PAD_X: u16 = 16;

/// Libellé discret (en-têtes de colonnes, légendes), en casse normale.
pub fn caps<'a>(s: &str, p: Pal) -> iced::widget::Text<'a> {
    text(s.to_string())
        .size(size::CAPTION)
        .font(UI_BOLD)
        .color(p.faint)
        .wrapping(iced::widget::text::Wrapping::None)
}

/// En-tête de panneau : titre, sous-titre facultatif, contrôles à droite.
fn panel_head<'a>(p: Pal, title: &str, sub: Option<String>, right: Option<El<'a>>) -> El<'a> {
    let mut t = row![text(title.to_string())
        .size(size::HEADING)
        .font(UI_HEAVY)
        .color(p.text)
        .wrapping(iced::widget::text::Wrapping::None)]
    .spacing(8)
    .align_y(Alignment::Center);
    if let Some(s) = sub {
        t = t.push(
            text(s)
                .size(size::SMALL)
                .color(p.faint)
                .wrapping(iced::widget::text::Wrapping::None),
        );
    }
    let mut r = row![t, horizontal_space()]
        .align_y(Alignment::Center)
        .height(30);
    if let Some(x) = right {
        r = r.push(x);
    }
    container(r)
        .padding(Padding::from([8, PAD_X]))
        .width(Length::Fill)
        .into()
}

/// Panneau avec en-tête et corps rembourré.
pub fn panel<'a>(
    p: Pal,
    title: &str,
    sub: Option<String>,
    right: Option<El<'a>>,
    body: El<'a>,
) -> El<'a> {
    container(column![
        panel_head(p, title, sub, right),
        divider(p),
        container(body)
            .padding(Padding::from([14, PAD_X]).bottom(16))
            .width(Length::Fill),
    ])
    .width(Length::Fill)
    .style(theme::card(p))
    .into()
}

/// Panneau dont le corps touche les bords (tableaux, listes).
pub fn panel_flush<'a>(
    p: Pal,
    title: &str,
    sub: Option<String>,
    right: Option<El<'a>>,
    body: El<'a>,
) -> El<'a> {
    container(column![panel_head(p, title, sub, right), divider(p), body])
        .width(Length::Fill)
        .style(theme::card(p))
        .into()
}

#[derive(Clone, Copy)]
pub enum Kind {
    Primary,
    Ghost,
    Danger,
    Text,
}

pub fn btn<'a>(p: Pal, label: &str, ico: Option<Ico>, kind: Kind, msg: Option<Message>) -> El<'a> {
    let enabled = msg.is_some();
    let fg = match kind {
        Kind::Primary => p.on_accent,
        Kind::Ghost | Kind::Text if !enabled => p.faint,
        Kind::Ghost | Kind::Text => p.text,
        Kind::Danger => p.danger,
    };
    let mut r = row![].spacing(7).align_y(Alignment::Center);
    if let Some(i) = ico {
        r = r.push(icon(
            i,
            15.0,
            if matches!(kind, Kind::Ghost | Kind::Text) && enabled {
                p.muted
            } else {
                fg
            },
        ));
    }
    r = r.push(
        text(label.to_string())
            .size(size::BODY)
            .font(UI_BOLD)
            .color(fg)
            .wrapping(iced::widget::text::Wrapping::None),
    );
    let pad = match kind {
        Kind::Text => Padding::from([6, 10]),
        _ => Padding::from([7, 12]),
    };
    let b = button(r).padding(pad).on_press_maybe(msg);
    match kind {
        Kind::Primary => b.style(theme::btn_primary(p)),
        Kind::Ghost => b.style(theme::btn_ghost(p)),
        Kind::Danger => b.style(theme::btn_danger(p)),
        Kind::Text => b.style(theme::btn_text(p)),
    }
    .into()
}

pub fn icon_btn<'a>(p: Pal, ico: Ico, color: Color, msg: Message) -> El<'a> {
    button(icon(ico, 15.0, color))
        .padding(5)
        .on_press(msg)
        .style(theme::btn_icon(p))
        .into()
}

/// Étiquette neutre ; la couleur ne sert qu'au texte.
pub fn chip<'a>(p: Pal, label: &str, color: Color) -> El<'a> {
    container(
        text(label.to_string())
            .size(size::CAPTION)
            .font(UI_BOLD)
            .color(color)
            .wrapping(iced::widget::text::Wrapping::None),
    )
    .padding(Padding::from([2, 7]))
    .style(theme::chip(color, p))
    .into()
}

/// Point d'état.
pub fn dot<'a>(color: Color, d: u16) -> El<'a> {
    container(Space::new(d, d))
        .style(theme::fill_round(color, f32::from(d) / 2.0))
        .into()
}

/// État : point et libellé sur un fond teinté de la même couleur.
pub fn state_chip<'a>(p: Pal, label: &str, color: Color) -> El<'a> {
    container(
        row![
            dot(color, 6),
            text(label.to_string())
                .size(size::CAPTION)
                .font(UI_HEAVY)
                .color(color)
                .wrapping(iced::widget::text::Wrapping::None),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([2, 7]))
    .style(theme::tint(color, p))
    .into()
}

/// Gravité : couleur et libellé (jamais la couleur seule).
pub fn severity_chip<'a>(p: Pal, s: Severity) -> El<'a> {
    state_chip(p, s.label(), p.severity(s))
}

/// Puce supprimable (listes manuelles, extensions...).
pub fn tag<'a>(p: Pal, label: &str, msg: Message) -> El<'a> {
    container(
        row![
            text(label.to_string())
                .size(size::SMALL)
                .font(MONO)
                .color(p.text),
            button(icon(Ico::Close, 12.0, p.muted))
                .padding(2)
                .on_press(msg)
                .style(theme::btn_icon(p)),
        ]
        .spacing(4)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([2, 3]).left(9))
    .style(theme::chip(p.text, p))
    .into()
}

pub fn seg<'a>(p: Pal, items: Vec<(String, bool, Message)>) -> El<'a> {
    let mut r = row![].spacing(2);
    for (label, active, msg) in items {
        r = r.push(
            button(
                text(label)
                    .size(size::SMALL)
                    .font(if active { UI_BOLD } else { UI })
                    .wrapping(iced::widget::text::Wrapping::None),
            )
            .padding(Padding::from([4, 10]))
            .on_press(msg)
            .style(theme::btn_seg(p, active)),
        );
    }
    container(r).padding(2).style(theme::seg_track(p)).into()
}

fn label_block<'a>(p: Pal, label: &str, help: &str, input: El<'a>) -> El<'a> {
    let mut c = column![text(label.to_string())
        .size(size::SMALL)
        .font(UI_BOLD)
        .color(p.text)]
    .spacing(6)
    .width(Length::Fill);
    c = c.push(input);
    if !help.is_empty() {
        c = c.push(text(help.to_string()).size(size::CAPTION).color(p.faint));
    }
    c.into()
}

pub fn field<'a>(
    p: Pal,
    label: &str,
    value: &str,
    placeholder: &str,
    on: impl Fn(String) -> Message + 'a,
) -> El<'a> {
    field_help(p, label, "", value, placeholder, on)
}

/// Champ avec texte d'aide sous la saisie.
pub fn field_help<'a>(
    p: Pal,
    label: &str,
    help: &str,
    value: &str,
    placeholder: &str,
    on: impl Fn(String) -> Message + 'a,
) -> El<'a> {
    label_block(
        p,
        label,
        help,
        text_input(placeholder, value)
            .on_input(on)
            .font(MONO)
            .size(size::BODY)
            .padding(Padding::from([7, 10]))
            .style(theme::input(p))
            .into(),
    )
}

/// Champ masqué (mot de passe, jeton).
pub fn secret_field<'a>(
    p: Pal,
    label: &str,
    value: &str,
    placeholder: &str,
    on: impl Fn(String) -> Message + 'a,
) -> El<'a> {
    label_block(
        p,
        label,
        "",
        text_input(placeholder, value)
            .on_input(on)
            .secure(true)
            .font(MONO)
            .size(size::BODY)
            .padding(Padding::from([7, 10]))
            .style(theme::input(p))
            .into(),
    )
}

/// Boîte de recherche.
pub fn search_box<'a>(
    p: Pal,
    placeholder: &str,
    value: &str,
    on: impl Fn(String) -> Message + 'a,
    submit: Option<Message>,
    width: f32,
) -> El<'a> {
    let mut input = text_input(placeholder, value)
        .on_input(on)
        .size(size::BODY)
        .padding(Padding::from([6, 0]))
        .style(theme::input_bare(p));
    if let Some(m) = submit {
        input = input.on_submit(m);
    }
    container(
        row![icon(Ico::Search, 15.0, p.faint), input]
            .spacing(8)
            .align_y(Alignment::Center),
    )
    .padding(Padding::from([0, 10]))
    .width(Length::Fixed(width))
    .style(theme::seg_track(p))
    .into()
}

pub fn input_add<'a>(
    p: Pal,
    placeholder: &str,
    value: &str,
    on: impl Fn(String) -> Message + 'a,
    submit: Message,
) -> El<'a> {
    row![
        text_input(placeholder, value)
            .on_input(on)
            .on_submit(submit.clone())
            .font(MONO)
            .size(size::BODY)
            .padding(Padding::from([7, 10]))
            .style(theme::input(p)),
        button(
            row![
                icon(Ico::Plus, 14.0, p.muted),
                text("Ajouter").size(size::BODY).font(UI_BOLD).color(p.text)
            ]
            .spacing(6)
            .align_y(Alignment::Center)
        )
        .padding(Padding::from([7, 12]))
        .on_press(submit)
        .style(theme::btn_ghost(p)),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

pub fn toggle_row<'a>(
    p: Pal,
    label: &str,
    hint: &str,
    value: bool,
    on: impl Fn(bool) -> Message + 'a,
) -> El<'a> {
    let mut col = column![text(label.to_string())
        .size(size::BODY)
        .font(UI_BOLD)
        .color(p.text)]
    .spacing(2);
    if !hint.is_empty() {
        col = col.push(text(hint.to_string()).size(size::SMALL).color(p.muted));
    }
    row![
        col.width(Length::Fill),
        toggler(value)
            .on_toggle(on)
            .size(18)
            .style(theme::toggle(p)),
    ]
    .spacing(16)
    .align_y(Alignment::Center)
    .into()
}

/// Cellule de tableau à largeur fixe ou extensible, contenu tronqué.
pub fn cell<'a>(content: impl Into<El<'a>>, width: Length) -> El<'a> {
    container(content).width(width).clip(true).into()
}

/// Texte de données sur une seule ligne (cellules, valeurs).
pub fn mono<'a>(s: impl ToString, size: u16, color: Color) -> iced::widget::Text<'a> {
    text(s.to_string())
        .size(size)
        .font(MONO)
        .color(color)
        .wrapping(iced::widget::text::Wrapping::None)
}

/// Texte de données pouvant passer à la ligne (chemins).
pub fn mono_wrap<'a>(s: impl ToString, size: u16, color: Color) -> iced::widget::Text<'a> {
    text(s.to_string())
        .size(size)
        .font(MONO)
        .color(color)
        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
}

/// Extrait de commande ou de configuration.
pub fn code<'a>(p: Pal, s: &str) -> El<'a> {
    container(
        text(s.to_string())
            .size(size::CAPTION)
            .font(CODE)
            .color(p.muted),
    )
    .padding(Padding::from([10, 12]))
    .width(Length::Fill)
    .style(theme::code_block(p))
    .into()
}

/// État vide : dit ce qui manque et quoi faire.
pub fn empty_state<'a>(p: Pal, ico: Ico, title: &str, hint: &str) -> El<'a> {
    container(
        column![
            container(icon(ico, 18.0, p.muted))
                .width(36)
                .height(36)
                .center_x(36)
                .center_y(36)
                .style(theme::raised(p)),
            text(title.to_string())
                .size(size::BODY)
                .font(UI_HEAVY)
                .color(p.text),
            text(hint.to_string())
                .size(size::SMALL)
                .color(p.muted)
                .align_x(iced::alignment::Horizontal::Center),
        ]
        .spacing(8)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(Padding::from([36, 24]))
    .center_x(Length::Fill)
    .into()
}

pub fn hint<'a>(p: Pal, s: &str) -> El<'a> {
    text(s.to_string()).size(size::SMALL).color(p.muted).into()
}

/// Ligne « libellé : valeur » (panneaux de détail).
pub fn kv<'a>(p: Pal, k: &str, v: El<'a>) -> El<'a> {
    row![
        container(text(k.to_string()).size(size::SMALL).color(p.faint)).width(Length::Fixed(118.0)),
        container(v).width(Length::Fill),
    ]
    .spacing(12)
    .align_y(Alignment::Start)
    .into()
}

/// Zone défilante, barre fine visible au survol.
pub fn vscroll<'a>(p: Pal, content: impl Into<El<'a>>) -> El<'a> {
    scrollable(content)
        .direction(theme::thin_bar())
        .style(theme::scroll(p))
        .height(Length::Fill)
        .into()
}

/// Séparateur horizontal fin.
pub fn divider<'a>(p: Pal) -> El<'a> {
    container(Space::new(Length::Fill, 1))
        .style(theme::fill(p.line))
        .into()
}

/// Séparateur vertical fin.
pub fn vdivider<'a>(p: Pal) -> El<'a> {
    container(Space::new(1, Length::Fill))
        .style(theme::fill(p.line))
        .into()
}

/// Barre de proportion dans une cellule (part d'un total).
pub fn ratio_bar<'a>(p: Pal, ratio: f32, color: Color) -> El<'a> {
    let r = ratio.clamp(0.0, 1.0);
    let filled = (r * 1000.0).round() as u16;
    container(
        row![
            container(Space::new(Length::FillPortion(filled.max(1)), 4))
                .style(theme::fill_round(color, 2.0)),
            Space::new(Length::FillPortion((1000 - filled).max(1)), 4),
        ]
        .width(Length::Fill),
    )
    .style(theme::fill_round(p.raised, 2.0))
    .width(Length::Fill)
    .into()
}
