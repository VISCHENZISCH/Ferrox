//! Page Paramètres : écoute, DNS, interception TLS, détection, données et API.

use super::widgets::{
    btn, code, field, field_help, hint, kv, mono, mono_wrap, panel, secret_field, seg, toggle_row,
    vscroll, El, Kind, GAP, PAD_X,
};
use crate::app::{App, Field, Message, Toggle};
use crate::icons::{icon, Ico};
use crate::theme::{self, size, Pal};
use ferrox_core::config::DnsBlockMode;
use iced::widget::{column, container, horizontal_space, row, text};
use iced::{Alignment, Length, Padding};

fn section<'a>(p: Pal, s: &str) -> El<'a> {
    text(s.to_string())
        .size(size::SMALL)
        .font(crate::theme::UI_HEAVY)
        .color(p.muted)
        .into()
}

pub fn view(app: &App, p: Pal) -> El<'_> {
    let d = &app.draft;
    let fm = &app.form;

    let proxy = panel(
        p,
        "Proxy",
        None,
        None,
        column![
            toggle_row(p, "Proxy actif", "HTTP, HTTPS par CONNECT et modes transparents.", d.proxy.enabled, |v| Message::Flag(Toggle::Proxy, v)),
            field(p, "Proxy explicite (navigateurs, système)", &fm.proxy_listen, "127.0.0.1:3128", |v| Message::Form(Field::ProxyListen, v)),
            row![
                field(p, "Transparent HTTP", &fm.transparent_http, "désactivé", |v| Message::Form(Field::TransparentHttp, v)),
                field(p, "Transparent HTTPS (SNI)", &fm.transparent_https, "désactivé", |v| Message::Form(Field::TransparentHttps, v)),
            ]
            .spacing(12),
            row![
                field_help(p, "Clients autorisés", "Réseaux CIDR ; les autres sont refusés.", &fm.proxy_allow, "127.0.0.0/8, ::1/128", |v| Message::Form(Field::ProxyAllow, v)),
                field_help(p, "Ports CONNECT", "Bloque les relais SMTP et l'accès aux services internes.", &fm.connect_ports, "443, 8443", |v| Message::Form(Field::ConnectPorts, v)),
            ]
            .spacing(12),
            row![
                field(p, "Identifiant (authentification Basic)", &fm.auth_user, "désactivée", |v| Message::Form(Field::AuthUser, v)),
                secret_field(p, "Mot de passe", &fm.auth_password, "", |v| Message::Form(Field::AuthPassword, v)),
            ]
            .spacing(12),
            section(p, "Configuration automatique des navigateurs"),
            kv(p, "Fichier PAC", mono(format!("http://{}/proxy.pac", fm.proxy_listen.trim()), size::SMALL, p.accent_ink).into()),
            section(p, "Mode transparent sur une passerelle Linux"),
            code(
                p,
                "iptables -t nat -A PREROUTING -i <lan> -p tcp --dport 80  -j REDIRECT --to-port 8081\n\
                 iptables -t nat -A PREROUTING -i <lan> -p tcp --dport 443 -j REDIRECT --to-port 8443"
            ),
        ]
        .spacing(14)
        .into(),
    );

    let dns = panel(
        p,
        "DNS intégré",
        None,
        None,
        column![
            toggle_row(p, "Résolveur actif", "Filtre, met en cache et analyse les requêtes de noms.", d.dns.enabled, |v| Message::Flag(Toggle::Dns, v)),
            field(p, "Écoute (UDP et TCP)", &fm.dns_listen, "127.0.0.1:5335", |v| Message::Form(Field::DnsListen, v)),
            field_help(
                p,
                "Résolveurs amont",
                "1.1.1.1:53 en clair, tls://1.1.1.1:853#cloudflare-dns.com en DNS sur TLS, https://1.1.1.1/dns-query en DNS sur HTTPS.",
                &fm.upstreams,
                "1.1.1.1:53, 9.9.9.9:53",
                |v| Message::Form(Field::Upstreams, v)
            ),
            row![
                text("Réponse aux domaines bloqués").size(size::SMALL).color(p.text),
                horizontal_space(),
                seg(
                    p,
                    vec![
                        ("NXDOMAIN".into(), d.dns.block_mode == DnsBlockMode::Nxdomain, Message::BlockMode(DnsBlockMode::Nxdomain)),
                        ("0.0.0.0".into(), d.dns.block_mode == DnsBlockMode::Sinkhole, Message::BlockMode(DnsBlockMode::Sinkhole)),
                    ]
                ),
            ]
            .align_y(Alignment::Center),
            field_help(p, "Clients autorisés", "Un résolveur ouvert sert aux attaques par amplification : listez seulement vos réseaux.", &fm.dns_allow, "127.0.0.0/8, ::1/128", |v| Message::Form(Field::DnsAllow, v)),
        ]
        .spacing(14)
        .into(),
    );

    let ca_path = app.ca_path.as_ref().map(|p| p.display().to_string());
    let ca_dir = app.paths.ca_dir(&d.tls);
    let mut ca_actions = row![btn(
        p,
        "Créer la CA",
        Some(Ico::Key),
        Kind::Ghost,
        Some(Message::GenerateCa)
    )]
    .spacing(8);
    if let Some(cp) = &ca_path {
        ca_actions = ca_actions.push(btn(
            p,
            "Copier le chemin",
            None,
            Kind::Ghost,
            Some(Message::Copy(cp.clone())),
        ));
        ca_actions = ca_actions.push(btn(
            p,
            "Régénérer",
            Some(Ico::Refresh),
            Kind::Danger,
            Some(Message::RenewCa),
        ));
    }
    ca_actions = ca_actions.push(btn(
        p,
        "Dossier",
        None,
        Kind::Ghost,
        Some(Message::OpenFolder(ca_dir)),
    ));
    let tls = panel(
        p,
        "Interception TLS",
        None,
        None,
        column![
            toggle_row(
                p,
                "Déchiffrer le HTTPS",
                "Donne l'URL, le User-Agent et les fichiers des sites chiffrés. Installez d'abord la CA sur les postes, avec leur accord.",
                d.tls.mitm,
                |v| Message::Flag(Toggle::Mitm, v)
            ),
            kv(
                p,
                "Certificat CA",
                mono_wrap(ca_path.clone().unwrap_or_else(|| "pas encore créé".into()), size::SMALL, if ca_path.is_some() { p.text } else { p.faint }).into()
            ),
            ca_actions,
            row![
                field_help(p, "Validité d'une nouvelle CA (jours)", "Une CA régénérée doit être réinstallée.", &fm.ca_days, "825", |v| Message::Form(Field::CaDays, v)),
                field_help(p, "Jamais intercepter", "Banques, applications à certificat épinglé.", &fm.bypass, "apple.com, banque.fr", |v| Message::Form(Field::Bypass, v)),
            ]
            .spacing(12),
            hint(p, "Un site qui refuse le certificat trois fois passe en tunnel direct pendant une heure."),
        ]
        .spacing(14)
        .into(),
    );

    let detect = panel(
        p,
        "Détection",
        Some("appliquée sans redémarrer".into()),
        None,
        column![
            section(p, "Balises C2"),
            row![
                field(p, "Gigue maximale (%)", &fm.beacon_cv, "15", |v| {
                    Message::Form(Field::BeaconCv, v)
                }),
                field(p, "Contacts minimum", &fm.beacon_min, "8", |v| {
                    Message::Form(Field::BeaconMin, v)
                }),
            ]
            .spacing(12),
            section(p, "Exfiltration"),
            row![
                field(p, "Envoi unique (Mo)", &fm.single_mb, "20", |v| {
                    Message::Form(Field::SingleMb, v)
                }),
                field(p, "Volume sur 5 min (Mo)", &fm.window_mb, "100", |v| {
                    Message::Form(Field::WindowMb, v)
                }),
            ]
            .spacing(12),
            section(p, "DNS et User-Agent"),
            row![
                field(
                    p,
                    "Entropie DGA (bits par caractère)",
                    &fm.entropy,
                    "3.5",
                    |v| Message::Form(Field::Entropy, v)
                ),
                container(toggle_row(
                    p,
                    "Alerter sans User-Agent",
                    "",
                    d.detect.user_agent.alert_empty,
                    |v| Message::Flag(Toggle::UaEmpty, v)
                ))
                .width(Length::Fill)
                .padding(Padding::ZERO.top(20)),
            ]
            .spacing(12),
            field_help(
                p,
                "Fichier de règles TOML",
                "Vide : rules.toml dans le dossier de données.",
                &fm.rules_file,
                &app.paths
                    .rules_file(&ferrox_core::config::DetectConfig::default())
                    .display()
                    .to_string(),
                |v| Message::Form(Field::RulesFile, v)
            ),
        ]
        .spacing(14)
        .into(),
    );

    let logs_dir = app.paths.logs_dir(&d.log);
    let data = panel(
        p,
        "Journaux et données",
        Some("rétention appliquée sans redémarrer".into()),
        Some(btn(
            p,
            "Journaux",
            Some(Ico::External),
            Kind::Text,
            Some(Message::OpenFolder(logs_dir.clone())),
        )),
        column![
            toggle_row(
                p,
                "Journaux JSON Lines (ECS)",
                "traffic-AAAA-MM-JJ.jsonl et alerts-AAAA-MM-JJ.jsonl, prêts pour un SIEM.",
                d.log.jsonl,
                |v| Message::Flag(Toggle::Jsonl, v)
            ),
            toggle_row(
                p,
                "Masquer les paramètres d'URL",
                "?q=secret devient ?q=* dans les journaux (données personnelles).",
                d.log.mask_query,
                |v| Message::Flag(Toggle::MaskQuery, v)
            ),
            row![
                field_help(
                    p,
                    "Conserver (jours)",
                    "0 : sans limite.",
                    &fm.retention_days,
                    "30",
                    |v| Message::Form(Field::RetentionDays, v)
                ),
                field_help(
                    p,
                    "Taille maximale (Mio)",
                    "Les plus anciens partent d'abord.",
                    &fm.max_log_mb,
                    "2048",
                    |v| Message::Form(Field::MaxLogMb, v)
                ),
            ]
            .spacing(12),
            field(
                p,
                "Dossier des journaux",
                &fm.log_dir,
                &logs_dir.display().to_string(),
                |v| Message::Form(Field::LogDir, v)
            ),
            field_help(
                p,
                "Syslog UDP vers un SIEM",
                "hôte:port, format RFC 5424.",
                &fm.syslog,
                "désactivé",
                |v| Message::Form(Field::Syslog, v)
            ),
            toggle_row(
                p,
                "Historique SQLite",
                "Agrégats par minute et alertes, pour la page Historique.",
                d.history.enabled,
                |v| Message::Flag(Toggle::History, v)
            ),
            row![
                field_help(
                    p,
                    "Historique : conserver (jours)",
                    "0 : sans limite.",
                    &fm.history_days,
                    "30",
                    |v| Message::Form(Field::HistoryDays, v)
                ),
                field_help(
                    p,
                    "Mise à jour des listes (heures)",
                    "0 : manuelle seulement.",
                    &fm.update_hours,
                    "24",
                    |v| Message::Form(Field::UpdateHours, v)
                ),
            ]
            .spacing(12),
            field(
                p,
                "Dossier des catégories UT1",
                &fm.categories_dir,
                &app.paths.categories_dir(&d.filter).display().to_string(),
                |v| Message::Form(Field::CategoriesDir, v)
            ),
        ]
        .spacing(14)
        .into(),
    );

    let api_base = format!("http://{}", fm.api_listen.trim());
    let api = panel(
        p,
        "API locale et métriques",
        None,
        None,
        column![
            toggle_row(p, "API en lecture seule", "Instantané, alertes et historique en JSON, compteurs Prometheus sur /metrics.", d.api.enabled, |v| Message::Flag(Toggle::Api, v)),
            row![
                field(p, "Écoute", &fm.api_listen, "127.0.0.1:9898", |v| Message::Form(Field::ApiListen, v)),
                field(p, "Clients autorisés", &fm.api_allow, "127.0.0.0/8, ::1/128", |v| Message::Form(Field::ApiAllow, v)),
            ]
            .spacing(12),
            secret_field(p, "Jeton (Authorization: Bearer)", &fm.api_token, "facultatif", |v| Message::Form(Field::ApiToken, v)),
            code(
                p,
                &format!(
                    "curl {api_base}/api/v1/health\ncurl {api_base}/api/v1/alerts?since=0\ncurl {api_base}/metrics"
                )
            ),
        ]
        .spacing(14)
        .into(),
    );

    let places = panel(
        p,
        "Emplacements",
        None,
        Some(btn(
            p,
            "Données",
            Some(Ico::External),
            Kind::Text,
            Some(Message::OpenFolder(app.paths.data_dir.clone())),
        )),
        column![
            kv(
                p,
                "Configuration",
                mono_wrap(
                    app.paths.config_file.display().to_string(),
                    size::SMALL,
                    p.text
                )
                .into()
            ),
            kv(
                p,
                "Données",
                mono_wrap(
                    app.paths.data_dir.display().to_string(),
                    size::SMALL,
                    p.text
                )
                .into()
            ),
        ]
        .spacing(10)
        .into(),
    );

    let footer = container(
        row![
            icon(Ico::Info, 15.0, p.faint),
            text("Les changements d'écoute, d'interception ou d'API redémarrent le moteur ; les autres s'appliquent à chaud.")
                .size(size::SMALL)
                .color(p.muted),
            horizontal_space(),
            btn(p, "Enregistrer", Some(Ico::Check), Kind::Primary, Some(Message::SaveSettings)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([10, PAD_X]))
    .style(theme::card(p));

    column![
        vscroll(
            p,
            row![
                column![proxy, dns, tls]
                    .spacing(GAP)
                    .width(Length::FillPortion(1)),
                column![detect, data, api, places]
                    .spacing(GAP)
                    .width(Length::FillPortion(1)),
            ]
            .spacing(GAP)
            .padding(Padding::ZERO.right(8)),
        ),
        footer,
    ]
    .spacing(GAP)
    .height(Length::Fill)
    .into()
}
