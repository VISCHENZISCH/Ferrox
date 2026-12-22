//! Graphiques sur canvas : pouls du trafic (aires), mini-courbes, barres empilées
//! (historique) et jauge de débit à graduations.

use crate::theme::{alpha, size, Pal, UI, UI_BOLD, UI_STRONG};
use iced::alignment::{Horizontal, Vertical};
use iced::mouse;
use iced::widget::canvas::{self, path, Frame, Geometry, LineDash, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};

fn nice_max(v: f32) -> f32 {
    if v <= 0.0 {
        return 4.0;
    }
    // Au moins 4 : les graduations 0 / moitié / max restent des entiers distincts.
    let v = v.max(4.0);
    let mag = 10f32.powf(v.log10().floor());
    let n = v / mag;
    let step = if n <= 1.0 {
        1.0
    } else if n <= 2.0 {
        2.0
    } else if n <= 5.0 {
        5.0
    } else {
        10.0
    };
    step * mag
}

fn short(v: f32) -> String {
    if v >= 1_000_000.0 {
        format!("{:.1}M", v / 1_000_000.0).replace(".0M", "M")
    } else if v >= 1000.0 {
        format!("{:.1}k", v / 1000.0).replace(".0k", "k")
    } else {
        format!("{v:.0}")
    }
}

fn label(content: String, at: Point, size: f32, color: Color, h: Horizontal, v: Vertical) -> Text {
    Text {
        content,
        position: at,
        color,
        size: size.into(),
        font: UI,
        horizontal_alignment: h,
        vertical_alignment: v,
        ..Text::default()
    }
}

/// Infobulle sombre à lignes multiples, posée près de `x` sans sortir du cadre.
fn tooltip(f: &mut Frame, p: Pal, x: f32, top: f32, max_x: f32, lines: &[(Color, String)]) {
    let w = lines
        .iter()
        .map(|(_, l)| l.chars().count() as f32 * 6.6 + 34.0)
        .fold(120.0, f32::max);
    let h = 12.0 + 17.0 * lines.len() as f32;
    let tx = if x + 12.0 + w <= max_x {
        x + 12.0
    } else {
        (x - 12.0 - w).max(0.0)
    };
    f.fill(
        &Path::rounded_rectangle(Point::new(tx, top), Size::new(w, h), 7.0.into()),
        p.ink,
    );
    for (k, (c, l)) in lines.iter().enumerate() {
        let y = top + 8.0 + 17.0 * k as f32;
        let text_x = if *c == Color::TRANSPARENT {
            tx + 10.0
        } else {
            f.fill(
                &Path::rounded_rectangle(
                    Point::new(tx + 10.0, y + 3.5),
                    Size::new(8.0, 8.0),
                    2.0.into(),
                ),
                *c,
            );
            tx + 24.0
        };
        f.fill_text(Text {
            font: UI_BOLD,
            ..label(
                l.clone(),
                Point::new(text_x, y),
                f32::from(size::CAPTION),
                p.on_ink,
                Horizontal::Left,
                Vertical::Top,
            )
        });
    }
}

/// Pouls du trafic : requêtes web par seconde en aire, DNS en ligne pointillée,
/// blocages en traits rouges au pied du graphique ; réticule et infobulle au survol.
pub struct Pulse {
    pub web: Vec<f32>,
    pub dns: Vec<f32>,
    pub blocked: Vec<f32>,
    pub pal: Pal,
}

impl<M> canvas::Program<M> for Pulse {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let p = self.pal;
        let mut f = Frame::new(renderer, bounds.size());
        let n = self.web.len().max(2);
        let (left, right, bottom, top) = (34.0, 4.0, 22.0, 8.0);
        let w = bounds.width - left - right;
        let h = bounds.height - bottom - top;
        let max = nice_max(
            self.web
                .iter()
                .chain(self.dns.iter())
                .copied()
                .fold(0.0, f32::max),
        );
        let x = |i: usize| left + w * i as f32 / (n - 1) as f32;
        let y = |v: f32| top + h - h * (v / max).min(1.0);

        // Grille : trois filets horizontaux, valeurs à gauche.
        for k in 0..=2 {
            let v = max * k as f32 / 2.0;
            let yy = y(v);
            f.stroke(
                &Path::line(Point::new(left, yy), Point::new(left + w, yy)),
                Stroke::default()
                    .with_color(if k == 0 { p.line_strong } else { p.line })
                    .with_width(1.0),
            );
            f.fill_text(label(
                short(v),
                Point::new(left - 8.0, yy),
                size::MICRO,
                p.faint,
                Horizontal::Right,
                Vertical::Center,
            ));
        }
        // Repères de temps.
        for (i, t) in [
            (0usize, format!("-{} s", n)),
            (n / 2, format!("-{} s", n / 2)),
            (n - 1, "maintenant".to_string()),
        ] {
            let h_al = if i == 0 {
                Horizontal::Left
            } else if i == n - 1 {
                Horizontal::Right
            } else {
                Horizontal::Center
            };
            f.fill_text(label(
                t,
                Point::new(x(i), top + h + 8.0),
                size::MICRO,
                p.faint,
                h_al,
                Vertical::Top,
            ));
        }

        // Blocages : traits au pied du graphique.
        let bmax = self.blocked.iter().copied().fold(0.0, f32::max).max(1.0);
        for (i, b) in self.blocked.iter().enumerate() {
            if *b > 0.0 {
                let bh = 3.0 + 9.0 * (b / bmax);
                f.fill(
                    &Path::rectangle(Point::new(x(i) - 1.0, top + h - bh), Size::new(2.0, bh)),
                    alpha(p.danger, 0.85),
                );
            }
        }

        // Aire du trafic web.
        if self.web.iter().any(|v| *v > 0.0) {
            let line = Path::new(|b| {
                for (i, v) in self.web.iter().enumerate() {
                    let pt = Point::new(x(i), y(*v));
                    if i == 0 {
                        b.move_to(pt)
                    } else {
                        b.line_to(pt)
                    }
                }
            });
            let area = Path::new(|b| {
                b.move_to(Point::new(x(0), top + h));
                for (i, v) in self.web.iter().enumerate() {
                    b.line_to(Point::new(x(i), y(*v)));
                }
                b.line_to(Point::new(x(self.web.len().saturating_sub(1)), top + h));
                b.close();
            });
            f.fill(&area, alpha(p.series, if p.dark { 0.16 } else { 0.12 }));
            f.stroke(
                &line,
                Stroke::default()
                    .with_color(p.series)
                    .with_width(1.6)
                    .with_line_join(canvas::LineJoin::Round),
            );
        }
        // DNS : ligne pointillée neutre.
        if self.dns.iter().any(|v| *v > 0.0) {
            let line = Path::new(|b| {
                for (i, v) in self.dns.iter().enumerate() {
                    let pt = Point::new(x(i), y(*v));
                    if i == 0 {
                        b.move_to(pt)
                    } else {
                        b.line_to(pt)
                    }
                }
            });
            f.stroke(
                &line,
                Stroke {
                    line_dash: LineDash {
                        segments: &[4.0, 3.0],
                        offset: 0,
                    },
                    ..Stroke::default().with_color(p.muted).with_width(1.3)
                },
            );
        }

        // Réticule et infobulle.
        if let Some(c) = cursor
            .position_in(bounds)
            .filter(|c| c.x >= left && c.x <= left + w)
        {
            let i = (((c.x - left) / w) * (n - 1) as f32).round() as usize;
            let i = i.min(self.web.len().saturating_sub(1));
            let xx = x(i);
            f.stroke(
                &Path::line(Point::new(xx, top), Point::new(xx, top + h)),
                Stroke::default().with_color(p.line_strong).with_width(1.0),
            );
            let wv = self.web.get(i).copied().unwrap_or(0.0);
            f.fill(&Path::circle(Point::new(xx, y(wv)), 3.5), p.series);
            let ago = n - 1 - i;
            tooltip(
                &mut f,
                p,
                xx,
                top,
                bounds.width,
                &[
                    (
                        Color::TRANSPARENT,
                        if ago == 0 {
                            "maintenant".into()
                        } else {
                            format!("il y a {ago} s")
                        },
                    ),
                    (p.series, format!("{wv:.0} requêtes web")),
                    (
                        p.muted,
                        format!(
                            "{:.0} requêtes DNS",
                            self.dns.get(i).copied().unwrap_or(0.0)
                        ),
                    ),
                    (
                        p.danger,
                        format!(
                            "{:.0} blocages",
                            self.blocked.get(i).copied().unwrap_or(0.0)
                        ),
                    ),
                ],
            );
        }
        vec![f.into_geometry()]
    }
}

/// Mini-courbe d'un indicateur (sans axe).
pub struct Sparkline {
    pub values: Vec<f32>,
    pub color: Color,
}

impl<M> canvas::Program<M> for Sparkline {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut f = Frame::new(renderer, bounds.size());
        let n = self.values.len();
        // Ligne de base : la courbe reste lisible même sans activité.
        f.stroke(
            &Path::line(
                Point::new(0.0, bounds.height - 0.5),
                Point::new(bounds.width, bounds.height - 0.5),
            ),
            Stroke::default()
                .with_color(alpha(self.color, 0.35))
                .with_width(1.0),
        );
        if n >= 2 {
            let max = self.values.iter().copied().fold(0.0, f32::max).max(1.0);
            let (w, h) = (bounds.width, bounds.height - 2.0);
            let pt =
                |i: usize, v: f32| Point::new(w * i as f32 / (n - 1) as f32, 1.0 + h - h * v / max);
            let area = Path::new(|b| {
                b.move_to(Point::new(0.0, bounds.height));
                for (i, v) in self.values.iter().enumerate() {
                    b.line_to(pt(i, *v));
                }
                b.line_to(Point::new(w, bounds.height));
                b.close();
            });
            f.fill(&area, alpha(self.color, 0.12));
            let line = Path::new(|b: &mut path::Builder| {
                for (i, v) in self.values.iter().enumerate() {
                    if i == 0 {
                        b.move_to(pt(i, *v))
                    } else {
                        b.line_to(pt(i, *v))
                    }
                }
            });
            f.stroke(
                &line,
                Stroke::default().with_color(self.color).with_width(1.3),
            );
        }
        vec![f.into_geometry()]
    }
}

/// Barres empilées (historique) : part autorisée et part bloquée, libellés espacés.
pub struct StackedBars {
    pub allowed: Vec<f32>,
    pub blocked: Vec<f32>,
    /// Libellé de chaque barre (infobulle) ; affiché sous l'axe tous les `every`.
    pub labels: Vec<String>,
    pub every: usize,
    pub unit: &'static str,
    pub pal: Pal,
}

impl<M> canvas::Program<M> for StackedBars {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let p = self.pal;
        let mut f = Frame::new(renderer, bounds.size());
        let n = self.allowed.len().max(1);
        let (left, bottom, top) = (40.0, 22.0, 8.0);
        let w = bounds.width - left;
        let h = bounds.height - bottom - top;
        let tot = |i: usize| {
            self.allowed.get(i).copied().unwrap_or(0.0)
                + self.blocked.get(i).copied().unwrap_or(0.0)
        };
        let max = nice_max((0..n).map(tot).fold(0.0, f32::max));
        let y = |v: f32| top + h - h * (v / max).min(1.0);
        for k in 0..=2 {
            let v = max * k as f32 / 2.0;
            let yy = y(v);
            f.stroke(
                &Path::line(Point::new(left, yy), Point::new(bounds.width, yy)),
                Stroke::default()
                    .with_color(if k == 0 { p.line_strong } else { p.line })
                    .with_width(1.0),
            );
            f.fill_text(label(
                short(v),
                Point::new(left - 8.0, yy),
                size::MICRO,
                p.faint,
                Horizontal::Right,
                Vertical::Center,
            ));
        }
        let slot = w / n as f32;
        let bw = (slot * 0.62).clamp(1.5, 22.0);
        let hover = cursor
            .position_in(bounds)
            .filter(|c| c.x >= left)
            .map(|c| (((c.x - left) / slot) as usize).min(n - 1));
        for i in 0..n {
            let cx = left + slot * (i as f32 + 0.5);
            let a = self.allowed.get(i).copied().unwrap_or(0.0);
            let b = self.blocked.get(i).copied().unwrap_or(0.0);
            let dim = hover.is_some_and(|k| k != i);
            let fa = if dim { alpha(p.series, 0.45) } else { p.series };
            let fb = if dim { alpha(p.danger, 0.45) } else { p.danger };
            if a > 0.0 {
                let y0 = y(a);
                f.fill(
                    &Path::rectangle(Point::new(cx - bw / 2.0, y0), Size::new(bw, top + h - y0)),
                    fa,
                );
            }
            if b > 0.0 {
                let y1 = y(a + b);
                f.fill(
                    &Path::rectangle(Point::new(cx - bw / 2.0, y1), Size::new(bw, y(a) - y1)),
                    fb,
                );
            }
            if self.every > 0 && i % self.every == 0 {
                if let Some(l) = self.labels.get(i) {
                    f.fill_text(label(
                        l.clone(),
                        Point::new(cx, top + h + 8.0),
                        size::MICRO,
                        p.faint,
                        Horizontal::Center,
                        Vertical::Top,
                    ));
                }
            }
        }
        if let Some(i) = hover {
            let cx = left + slot * (i as f32 + 0.5);
            tooltip(
                &mut f,
                p,
                cx,
                top,
                bounds.width,
                &[
                    (
                        Color::TRANSPARENT,
                        self.labels.get(i).cloned().unwrap_or_default(),
                    ),
                    (
                        p.series,
                        format!(
                            "{:.0} {} autorisées",
                            self.allowed.get(i).copied().unwrap_or(0.0),
                            self.unit
                        ),
                    ),
                    (
                        p.danger,
                        format!(
                            "{:.0} bloquées",
                            self.blocked.get(i).copied().unwrap_or(0.0)
                        ),
                    ),
                ],
            );
        }
        vec![f.into_geometry()]
    }
}

/// Jauge en arc composée de graduations : valeur au centre, légende dessous,
/// bornes de l'échelle aux deux extrémités de l'arc.
pub struct Gauge {
    pub ratio: f32,
    pub value: String,
    pub caption: String,
    pub min_label: String,
    pub max_label: String,
    pub pal: Pal,
}

impl<M> canvas::Program<M> for Gauge {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<Geometry> {
        let p = self.pal;
        let mut f = Frame::new(renderer, bounds.size());
        let cx = bounds.width / 2.0;
        // Place réservée sous l'arc pour les bornes de l'échelle.
        let r = (bounds.width / 2.0 - 4.0).min((bounds.height - 30.0) * 0.72);
        let cy = r + 6.0;
        let ticks = 46;
        let (start, span) = (200f32.to_radians(), 220f32.to_radians());
        let active = (self.ratio.clamp(0.0, 1.0) * ticks as f32).round() as usize;
        for i in 0..ticks {
            let a = start - span * i as f32 / (ticks - 1) as f32;
            let (c, s) = (a.cos(), a.sin());
            let len = if i % 5 == 0 { 20.0 } else { 15.0 };
            let p0 = Point::new(cx + (r - len) * c, cy - (r - len) * s);
            let p1 = Point::new(cx + r * c, cy - r * s);
            f.stroke(
                &Path::line(p0, p1),
                Stroke::default()
                    .with_color(if i < active { p.series } else { p.line_strong })
                    .with_width(if i % 5 == 0 { 2.2 } else { 1.6 })
                    .with_line_cap(canvas::LineCap::Round),
            );
        }
        f.fill_text(Text {
            font: UI_STRONG,
            ..label(
                self.value.clone(),
                Point::new(cx, cy - 4.0),
                // Taille réduite si le texte est long (« 578.0 Ko/s ») pour rester dans l'arc.
                if self.value.chars().count() > 7 {
                    f32::from(size::TITLE) + 2.0
                } else {
                    f32::from(size::DISPLAY)
                },
                p.text,
                Horizontal::Center,
                Vertical::Bottom,
            )
        });
        f.fill_text(label(
            self.caption.clone(),
            Point::new(cx, cy + 6.0),
            f32::from(size::SMALL),
            p.muted,
            Horizontal::Center,
            Vertical::Top,
        ));
        // Bornes sous les extrémités de l'arc (200° et -20°).
        let end = 20f32.to_radians();
        let (ex, ey) = (r * end.cos(), cy + r * end.sin() + 8.0);
        // Bornes alignées sur l'extérieur de l'arc : jamais coupées par le bord.
        for (txt, x, h) in [
            (&self.min_label, cx - ex - 6.0, Horizontal::Left),
            (&self.max_label, cx + ex + 6.0, Horizontal::Right),
        ] {
            f.fill_text(label(
                txt.clone(),
                Point::new(x, ey),
                size::MICRO,
                p.faint,
                h,
                Vertical::Top,
            ));
        }
        vec![f.into_geometry()]
    }
}
