//! Identité visuelle Ferrox, palette « Nocturne ».
//!
//! Principes (repris des consoles de référence : Linear, Vercel, Datadog, Grafana) :
//! - les zones se distinguent par des filets fins, pas par des aplats de couleur ;
//! - surfaces étagées en sombre : plus clair = plus proche (fond, panneau, survol, relief) ;
//! - le violet ne marque que l'élément actif et l'action principale (moins de 5 % de l'écran) ;
//! - les couleurs d'état ne se confondent jamais avec la marque, et sont toujours doublées
//!   d'un libellé ou d'une icône : vert autorisé, rouge bloqué, cyan inspecté, gris tunnel ;
//!   gravité gris, orange, rouge, magenta ;
//! - une seule famille (IBM Plex Sans), une échelle dense (`size`), trois rayons
//!   hiérarchisés (panneau, contrôle, puce).

use ferrox_core::event::Severity;
use iced::font::Weight;
use iced::widget::{button, container, scrollable, text_input, toggler};
use iced::{Background, Border, Color, Font, Shadow, Theme, Vector};

const FAMILY: &str = "IBM Plex Sans";
pub const UI: Font = Font::with_name(FAMILY);
pub const UI_BOLD: Font = Font {
    weight: Weight::Medium,
    ..Font::with_name(FAMILY)
};
pub const UI_HEAVY: Font = Font {
    weight: Weight::Semibold,
    ..Font::with_name(FAMILY)
};
/// Chiffres clés.
pub const UI_STRONG: Font = Font {
    weight: Weight::Bold,
    ..Font::with_name(FAMILY)
};
/// Données (domaines, adresses, chiffres) : même famille, pour une interface homogène.
pub const MONO: Font = UI;
/// Extraits de commandes et de configuration uniquement.
pub const CODE: Font = Font::with_name("JetBrains Mono");

/// Échelle typographique : toute taille de texte de l'interface vient d'ici.
pub mod size {
    /// Chiffres clés.
    pub const DISPLAY: u16 = 26;
    /// Titre de page.
    pub const TITLE: u16 = 17;
    /// Titres de panneaux.
    pub const HEADING: u16 = 14;
    /// Navigation, boutons, champs, cellules.
    pub const BODY: u16 = 13;
    /// Descriptions, aides.
    pub const SMALL: u16 = 12;
    /// Libellés, en-têtes de colonnes, puces.
    pub const CAPTION: u16 = 11;
    /// Axes des graphiques.
    pub const MICRO: f32 = 10.5;
}

/// Rayon des panneaux.
pub const RADIUS: f32 = 10.0;
/// Rayon des contrôles (boutons, champs).
pub const RADIUS_SM: f32 = 7.0;
/// Rayon des puces et badges.
pub const RADIUS_XS: f32 = 5.0;

const fn hex(v: u32) -> Color {
    Color {
        r: ((v >> 16) & 0xff) as f32 / 255.0,
        g: ((v >> 8) & 0xff) as f32 / 255.0,
        b: (v & 0xff) as f32 / 255.0,
        a: 1.0,
    }
}

pub fn alpha(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

/// Mélange opaque de deux couleurs (`t` = part de `a`). Préférable à la transparence pour du
/// texte posé sur une couleur vive : le rendu reste net et le contraste prévisible.
pub fn mix(a: Color, b: Color, t: f32) -> Color {
    Color {
        r: a.r * t + b.r * (1.0 - t),
        g: a.g * t + b.g * (1.0 - t),
        b: a.b * t + b.b * (1.0 - t),
        a: 1.0,
    }
}

pub fn hex_str(c: Color) -> String {
    format!(
        "#{:02X}{:02X}{:02X}",
        (c.r * 255.0).round() as u8,
        (c.g * 255.0).round() as u8,
        (c.b * 255.0).round() as u8
    )
}

#[derive(Clone, Copy, Debug)]
pub struct Pal {
    pub dark: bool,
    /// Fond général (et barre latérale).
    pub bg: Color,
    /// Panneaux.
    pub surface: Color,
    /// Survol d'une ligne ou d'un élément.
    pub hover: Color,
    /// Relief : champs, pistes, puces.
    pub raised: Color,
    pub line: Color,
    pub line_strong: Color,
    pub text: Color,
    pub muted: Color,
    pub faint: Color,
    /// Couleur principale : violet (boutons, élément actif).
    pub accent: Color,
    pub accent_hover: Color,
    pub on_accent: Color,
    /// Violet lisible en texte ou en icône sur le fond du thème.
    pub accent_ink: Color,
    /// Fond teinté (élément actif, sélection).
    pub accent_soft: Color,
    /// Série principale des graphiques.
    pub series: Color,
    /// Trafic déchiffré par l'interception TLS.
    pub inspect: Color,
    pub medium: Color,
    /// Neutre fort (infobulles, notifications).
    pub ink: Color,
    pub on_ink: Color,
    pub steel: Color,
    pub ok: Color,
    pub warn: Color,
    pub danger: Color,
    pub crit: Color,
}

impl Pal {
    pub const LIGHT: Pal = Pal {
        dark: false,
        bg: hex(0xF7F7F8),
        surface: hex(0xFFFFFF),
        hover: hex(0xF4F4F5),
        raised: hex(0xEFEFF1),
        line: hex(0xE7E7EA),
        line_strong: hex(0xD4D4D8),
        text: hex(0x18181B),
        muted: hex(0x63636B),
        faint: hex(0x9A9AA2),
        accent: hex(0x7C3AED),
        accent_hover: hex(0x6D28D9),
        on_accent: hex(0xFFFFFF),
        accent_ink: hex(0x6D3FD9),
        accent_soft: hex(0xF1EBFE),
        series: hex(0x7C3AED),
        inspect: hex(0x0E7490),
        medium: hex(0xB45309),
        ink: hex(0x18181B),
        on_ink: hex(0xFFFFFF),
        steel: hex(0xC4C4CC),
        ok: hex(0x0A8754),
        warn: hex(0xB45309),
        danger: hex(0xCF304A),
        crit: hex(0xB0247A),
    };

    pub const DARK: Pal = Pal {
        dark: true,
        bg: hex(0x0D0D0D),
        surface: hex(0x141414),
        hover: hex(0x1B1B1B),
        raised: hex(0x202020),
        line: hex(0x252525),
        line_strong: hex(0x333333),
        text: hex(0xEDEDED),
        muted: hex(0xA0A0A0),
        faint: hex(0x6B6B6B),
        accent: hex(0x7C3AED),
        accent_hover: hex(0x6D28D9),
        on_accent: hex(0xFFFFFF),
        accent_ink: hex(0xA78BFA),
        accent_soft: hex(0x221933),
        series: hex(0xA78BFA),
        inspect: hex(0x22D3EE),
        medium: hex(0xFF8A3D),
        ink: hex(0xEDEDED),
        on_ink: hex(0x111111),
        steel: hex(0x474747),
        ok: hex(0x34C38F),
        warn: hex(0xFF8A3D),
        danger: hex(0xF0566B),
        crit: hex(0xFF5CC0),
    };

    pub fn get(dark: bool) -> Pal {
        if dark {
            Pal::DARK
        } else {
            Pal::LIGHT
        }
    }

    /// Couleur par gravité : gris, orange, rouge, magenta.
    pub fn severity(&self, s: Severity) -> Color {
        match s {
            Severity::Low => self.muted,
            Severity::Medium => self.medium,
            Severity::High => self.danger,
            Severity::Critical => self.crit,
        }
    }

    pub fn theme(&self) -> Theme {
        Theme::custom(
            if self.dark {
                "Ferrox sombre"
            } else {
                "Ferrox clair"
            }
            .into(),
            iced::theme::Palette {
                background: self.bg,
                text: self.text,
                primary: self.accent,
                success: self.ok,
                danger: self.danger,
            },
        )
    }
}

fn border(color: Color, width: f32, radius: f32) -> Border {
    Border {
        color,
        width,
        radius: radius.into(),
    }
}

// ------------------------------------------------------------------ conteneurs

pub fn page_bg(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.bg.into()),
        text_color: Some(p.text),
        ..Default::default()
    }
}

/// Panneau : surface à peine plus claire que le fond, filet fin.
pub fn card(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.surface.into()),
        border: border(p.line, 1.0, RADIUS),
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn raised(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.raised.into()),
        border: border(p.line, 1.0, RADIUS_SM),
        text_color: Some(p.text),
        ..Default::default()
    }
}

/// Bloc de code (commandes, extraits de configuration).
pub fn code_block(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.bg.into()),
        border: border(p.line, 1.0, RADIUS_SM),
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn fill(color: Color) -> impl Fn(&Theme) -> container::Style {
    fill_round(color, 0.0)
}

pub fn fill_round(color: Color, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(color.into()),
        border: border(Color::TRANSPARENT, 0.0, radius),
        ..Default::default()
    }
}

/// Puce teintée d'une couleur d'état (fond à 12 %).
pub fn tint(color: Color, p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(alpha(color, if p.dark { 0.13 } else { 0.09 }).into()),
        border: border(Color::TRANSPARENT, 0.0, RADIUS_XS),
        text_color: Some(color),
        ..Default::default()
    }
}

/// Puce neutre à contour.
pub fn chip(color: Color, p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.raised.into()),
        border: border(Color::TRANSPARENT, 0.0, RADIUS_XS),
        text_color: Some(color),
        ..Default::default()
    }
}

pub fn toast(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.surface.into()),
        border: border(p.line_strong, 1.0, RADIUS),
        text_color: Some(p.text),
        shadow: Shadow {
            color: alpha(Color::BLACK, if p.dark { 0.55 } else { 0.14 }),
            offset: Vector::new(0.0, 10.0),
            blur_radius: 30.0,
        },
    }
}

pub fn tooltip_box(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.ink.into()),
        border: border(p.ink, 1.0, RADIUS_SM),
        text_color: Some(p.on_ink),
        ..Default::default()
    }
}

// ------------------------------------------------------------------ boutons

pub fn btn_primary(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let bg = match s {
            button::Status::Hovered => p.accent_hover,
            button::Status::Pressed => mix(p.accent_hover, Color::BLACK, 0.88),
            button::Status::Disabled => alpha(p.accent, 0.35),
            _ => p.accent,
        };
        button::Style {
            background: Some(bg.into()),
            text_color: p.on_accent,
            border: border(Color::TRANSPARENT, 0.0, RADIUS_SM),
            shadow: Shadow::default(),
        }
    }
}

/// Bouton secondaire : contour fin, fond du panneau.
pub fn btn_ghost(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let (bg, bd) = match s {
            button::Status::Hovered => (p.hover, p.line_strong),
            button::Status::Pressed => (p.raised, p.line_strong),
            _ => (p.surface, p.line_strong),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if matches!(s, button::Status::Disabled) {
                p.faint
            } else {
                p.text
            },
            border: border(bd, 1.0, RADIUS_SM),
            shadow: Shadow::default(),
        }
    }
}

/// Bouton texte sans cadre.
pub fn btn_text(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| button::Style {
        background: match s {
            button::Status::Hovered | button::Status::Pressed => Some(p.hover.into()),
            _ => None,
        },
        text_color: p.text,
        border: border(Color::TRANSPARENT, 0.0, RADIUS_SM),
        shadow: Shadow::default(),
    }
}

pub fn btn_danger(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let hovered = matches!(s, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(if hovered {
                alpha(p.danger, 0.12).into()
            } else {
                p.surface.into()
            }),
            text_color: p.danger,
            border: border(alpha(p.danger, 0.5), 1.0, RADIUS_SM),
            shadow: Shadow::default(),
        }
    }
}

/// Bouton icône discret.
pub fn btn_icon(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| button::Style {
        background: match s {
            button::Status::Hovered | button::Status::Pressed => Some(p.raised.into()),
            _ => None,
        },
        text_color: p.muted,
        border: border(Color::TRANSPARENT, 0.0, RADIUS_SM),
        shadow: Shadow::default(),
    }
}

/// Élément de navigation : fond relevé et filet discret pour la page active.
pub fn btn_nav(p: Pal, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let hovered = matches!(s, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: if active {
                Some(p.raised.into())
            } else if hovered {
                Some(p.hover.into())
            } else {
                None
            },
            text_color: p.text,
            border: border(Color::TRANSPARENT, 0.0, RADIUS_SM),
            shadow: Shadow::default(),
        }
    }
}

/// Ligne cliquable (liste d'alertes, de règles).
pub fn btn_row(p: Pal, selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let hovered = matches!(s, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: if selected {
                Some(p.accent_soft.into())
            } else if hovered {
                Some(p.hover.into())
            } else {
                None
            },
            text_color: p.text,
            border: border(Color::TRANSPARENT, 0.0, 0.0),
            shadow: Shadow::default(),
        }
    }
}

pub fn btn_seg(p: Pal, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let hovered = matches!(s, button::Status::Hovered);
        button::Style {
            background: if active {
                Some(p.surface.into())
            } else if hovered {
                Some(alpha(p.surface, 0.5).into())
            } else {
                None
            },
            text_color: if active { p.text } else { p.muted },
            border: border(
                if active {
                    p.line_strong
                } else {
                    Color::TRANSPARENT
                },
                1.0,
                RADIUS_SM - 2.0,
            ),
            shadow: Shadow::default(),
        }
    }
}

/// Fond des contrôles segmentés et des boîtes de recherche.
pub fn seg_track(p: Pal) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.raised.into()),
        border: border(p.line, 1.0, RADIUS_SM),
        ..Default::default()
    }
}

// ------------------------------------------------------------------ champs

pub fn input(p: Pal) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, s| {
        // Champ net : fond creusé, filet neutre, violet au focus.
        let (bd, bg) = match s {
            text_input::Status::Focused => (p.accent, p.bg),
            text_input::Status::Hovered => (p.line_strong, p.bg),
            text_input::Status::Disabled => (p.line, p.raised),
            _ => (p.line, p.bg),
        };
        text_input::Style {
            background: Background::Color(bg),
            border: border(bd, 1.0, RADIUS_SM),
            icon: p.muted,
            placeholder: p.faint,
            value: p.text,
            selection: alpha(p.accent, 0.35),
        }
    }
}

/// Champ sans cadre (intégré à une boîte de recherche).
pub fn input_bare(p: Pal) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, _| text_input::Style {
        background: Background::Color(Color::TRANSPARENT),
        border: border(Color::TRANSPARENT, 0.0, 0.0),
        icon: p.muted,
        placeholder: p.faint,
        value: p.text,
        selection: alpha(p.accent, 0.35),
    }
}

pub fn toggle(p: Pal) -> impl Fn(&Theme, toggler::Status) -> toggler::Style {
    move |_, s| {
        let on = matches!(
            s,
            toggler::Status::Active { is_toggled: true }
                | toggler::Status::Hovered { is_toggled: true }
        );
        toggler::Style {
            background: if on { p.accent } else { p.line_strong },
            background_border_width: 0.0,
            background_border_color: Color::TRANSPARENT,
            foreground: hex(0xFFFFFF),
            foreground_border_width: 0.0,
            foreground_border_color: Color::TRANSPARENT,
        }
    }
}

/// Barre de défilement fine, visible au survol seulement.
pub fn thin_bar() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(6)
            .scroller_width(6)
            .margin(2),
    )
}

pub fn scroll(p: Pal) -> impl Fn(&Theme, scrollable::Status) -> scrollable::Style {
    move |_, s| {
        let visible = matches!(
            s,
            scrollable::Status::Hovered { .. } | scrollable::Status::Dragged { .. }
        );
        let rail = scrollable::Rail {
            background: None,
            border: Border::default(),
            scroller: scrollable::Scroller {
                color: if visible {
                    p.line_strong
                } else {
                    Color::TRANSPARENT
                },
                border: border(Color::TRANSPARENT, 0.0, 3.0),
            },
        };
        scrollable::Style {
            container: container::Style::default(),
            vertical_rail: rail,
            horizontal_rail: rail,
            gap: None,
        }
    }
}
