//! Serveur HTTP de ferrox-web : interface statique embarquée + API d'observation et d'administration.

use bytes::Bytes;
use ferrox_core::access::{client_allowed, host_header_safe, origin_matches_host, Cidr};
use ferrox_core::api::metrics_text;
use ferrox_core::detect::rules::RuleSet;
use ferrox_core::engine::check_config;
use ferrox_core::event::now_ms;
use ferrox_core::history::HistoryReader;
use ferrox_core::{Config, Engine, Paths, SnapshotOpts};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");
const LOGO_MARK_TPL: &str = include_str!("../assets/logo-mark.svg.tpl");

const FONT_FIGTREE: &[u8] = include_bytes!("../assets/fonts/Figtree.ttf");
const FONT_LOGO: &[u8] = include_bytes!("../assets/fonts/Unbounded.ttf");
const FONT_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");
const FONT_SECTION: &[u8] = include_bytes!("../assets/fonts/IBMPlexMono-SemiBold.ttf");

fn brand_svg(name: &str) -> Option<&'static str> {
    Some(match name {
        "rust" => include_str!("../assets/brand/rust.svg"),
        "sqlite" => include_str!("../assets/brand/sqlite.svg"),
        "javascript" => include_str!("../assets/brand/javascript.svg"),
        "html5" => include_str!("../assets/brand/html5.svg"),
        "css" => include_str!("../assets/brand/css.svg"),
        "github" => include_str!("../assets/brand/github.svg"),
        "whatsapp" => include_str!("../assets/brand/whatsapp.svg"),
        "linkedin" => include_str!("../assets/brand/linkedin.svg"),
        _ => return None,
    })
}

fn icon_svg(name: &str) -> Option<&'static str> {
    Some(match name {
        "overview" => include_str!("../assets/icons/overview.svg"),
        "traffic" => include_str!("../assets/icons/traffic.svg"),
        "dns" => include_str!("../assets/icons/dns.svg"),
        "alert" => include_str!("../assets/icons/alert.svg"),
        "history" => include_str!("../assets/icons/history.svg"),
        "rules" => include_str!("../assets/icons/rules.svg"),
        "filter" => include_str!("../assets/icons/filter.svg"),
        "settings" => include_str!("../assets/icons/settings.svg"),
        "sun" => include_str!("../assets/icons/sun.svg"),
        "moon" => include_str!("../assets/icons/moon.svg"),
        "pause" => include_str!("../assets/icons/pause.svg"),
        "play" => include_str!("../assets/icons/play.svg"),
        "search" => include_str!("../assets/icons/search.svg"),
        "export" => include_str!("../assets/icons/export.svg"),
        "refresh" => include_str!("../assets/icons/refresh.svg"),
        "download" => include_str!("../assets/icons/download.svg"),
        "lock" => include_str!("../assets/icons/lock.svg"),
        "key" => include_str!("../assets/icons/key.svg"),
        "shield" => include_str!("../assets/icons/shield.svg"),
        "check" => include_str!("../assets/icons/check.svg"),
        "server" => include_str!("../assets/icons/server.svg"),
        "chart" => include_str!("../assets/icons/chart.svg"),
        "sliders" => include_str!("../assets/icons/sliders.svg"),
        "globe" => include_str!("../assets/icons/globe.svg"),
        "host" => include_str!("../assets/icons/host.svg"),
        "pulse" => include_str!("../assets/icons/pulse.svg"),
        "clock" => include_str!("../assets/icons/clock.svg"),
        "list" => include_str!("../assets/icons/list.svg"),
        "file" => include_str!("../assets/icons/file.svg"),
        "plus" => include_str!("../assets/icons/plus.svg"),
        "up" => include_str!("../assets/icons/up.svg"),
        "down" => include_str!("../assets/icons/down.svg"),
        "dots" => include_str!("../assets/icons/dots.svg"),
        "external" => include_str!("../assets/icons/external.svg"),
        "info" => include_str!("../assets/icons/info.svg"),
        "close" => include_str!("../assets/icons/close.svg"),
        "arrow" => include_str!("../assets/icons/arrow.svg"),
        "stop" => include_str!("../assets/icons/stop.svg"),
        "sort" => include_str!("../assets/icons/sort.svg"),
        _ => return None,
    })
}

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

pub struct WebState {
    pub engine: Engine,
    pub config: RwLock<Config>,
    pub initial_config: Config,
    pub paths: Paths,
    pub allow: Vec<Cidr>,
    pub token: Option<String>,
}

type Body = Full<Bytes>;

fn reply(status: StatusCode, ctype: &'static str, body: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    r
}

fn json<T: Serialize>(v: &T) -> Response<Body> {
    match serde_json::to_vec(v) {
        Ok(b) => reply(StatusCode::OK, "application/json; charset=utf-8", b),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

fn error(status: StatusCode, msg: &str) -> Response<Body> {
    let b = serde_json::json!({ "error": msg }).to_string();
    reply(status, "application/json; charset=utf-8", b)
}

fn query(req: &Request<Incoming>) -> HashMap<String, String> {
    req.uri()
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

fn num<T: std::str::FromStr>(q: &HashMap<String, String>, k: &str, default: T) -> T {
    q.get(k).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn token_ok(expected: &str, header: Option<&HeaderValue>) -> bool {
    let Some(given) = header
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
    else {
        return false;
    };
    let (a, b) = (expected.as_bytes(), given.trim().as_bytes());
    let mut diff = u8::from(a.len() != b.len());
    for (i, x) in a.iter().enumerate() {
        diff |= x ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

/// Lit le corps en s'arrêtant à `MAX_BODY_BYTES` : un envoi énorme est refusé pendant la
/// lecture, sans être d'abord chargé en mémoire.
async fn read_body(req: Request<Incoming>) -> Result<Bytes, (StatusCode, String)> {
    match http_body_util::Limited::new(req.into_body(), MAX_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) if e.is::<http_body_util::LengthLimitError>() => Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "corps trop volumineux".to_string(),
        )),
        Err(e) => Err((StatusCode::BAD_REQUEST, format!("corps illisible : {e}"))),
    }
}

#[derive(Serialize)]
struct RuleSummary {
    id: String,
    name: String,
    enabled: bool,
    severity: String,
    description: String,
}

#[derive(Deserialize)]
struct RulesUpdate {
    content: String,
}

async fn route(req: Request<Incoming>, state: Arc<WebState>) -> Response<Body> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    // Sans jeton, seule une adresse IP ou localhost est acceptée dans Host (« DNS
    // rebinding ») ; une écriture doit venir de la console elle-même (même origine).
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok());
    let has_token = state.token.as_deref().is_some_and(|t| !t.is_empty());
    if !has_token && !host_header_safe(host) {
        return error(
            StatusCode::FORBIDDEN,
            "hôte refusé : utilisez une adresse IP, localhost ou configurez un jeton",
        );
    }
    if method != Method::GET && method != Method::HEAD {
        let origin = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|h| h.to_str().ok());
        if !origin_matches_host(origin, host) {
            return error(StatusCode::FORBIDDEN, "requête d'un autre site refusée");
        }
    }

    // Assets statiques publics pour permettre l'affichage de la page et la saisie éventuelle du jeton.
    if method == Method::GET || method == Method::HEAD {
        match path.as_str() {
            "/" | "/index.html" => {
                return reply(StatusCode::OK, "text/html; charset=utf-8", INDEX_HTML)
            }
            "/assets/app.css" => return reply(StatusCode::OK, "text/css; charset=utf-8", APP_CSS),
            "/assets/app.js" => {
                return reply(
                    StatusCode::OK,
                    "application/javascript; charset=utf-8",
                    APP_JS,
                )
            }
            "/assets/logo.svg" => {
                let svg = LOGO_MARK_TPL
                    .replace("{INK}", "#7C3AED")
                    .replace("{BASE}", "#FFFFFF");
                return reply(StatusCode::OK, "image/svg+xml", svg);
            }
            "/assets/fonts/Figtree.ttf" => return reply(StatusCode::OK, "font/ttf", FONT_FIGTREE),
            "/assets/fonts/Unbounded.ttf" => return reply(StatusCode::OK, "font/ttf", FONT_LOGO),
            "/assets/fonts/IBMPlexMono-SemiBold.ttf" => {
                return reply(StatusCode::OK, "font/ttf", FONT_SECTION)
            }
            "/assets/fonts/JetBrainsMono-Regular.ttf" => {
                return reply(StatusCode::OK, "font/ttf", FONT_MONO)
            }
            _ => {
                if let Some(name) = path
                    .strip_prefix("/assets/icons/")
                    .and_then(|s| s.strip_suffix(".svg"))
                {
                    if let Some(svg) = icon_svg(name) {
                        return reply(StatusCode::OK, "image/svg+xml", svg);
                    }
                }
                if let Some(svg) = path
                    .strip_prefix("/assets/brand/")
                    .and_then(|s| s.strip_suffix(".svg"))
                    .and_then(brand_svg)
                {
                    return reply(StatusCode::OK, "image/svg+xml", svg);
                }
            }
        }
    }

    if let Some(tok) = state.token.as_deref().filter(|t| !t.is_empty()) {
        if !token_ok(tok, req.headers().get(header::AUTHORIZATION)) {
            let mut r = error(StatusCode::UNAUTHORIZED, "jeton manquant ou invalide");
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return r;
        }
    }

    let q = query(&req);
    let stats = state.engine.stats();
    let info = state.engine.info();

    match (method, path.as_str()) {
        (Method::GET | Method::HEAD, "/metrics") => reply(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            metrics_text(&stats, &info),
        ),
        (Method::GET | Method::HEAD, "/api/v1/health" | "/healthz") => json(&serde_json::json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_s": stats.snapshot(SnapshotOpts { recent: 0, alerts: 0, series: 0, top: 0 }).uptime_s,
            "auth_required": state.token.as_deref().is_some_and(|t| !t.is_empty()),
        })),
        (Method::GET | Method::HEAD, "/api/v1/status") => json(&*info),
        (Method::GET | Method::HEAD, "/api/v1/snapshot") => json(&stats.snapshot(SnapshotOpts {
            recent: num(&q, "recent", 200usize).min(1500),
            alerts: num(&q, "alerts", 200usize).min(2000),
            series: num(&q, "series", 60usize).min(300),
            top: num(&q, "top", 10usize).min(100),
        })),
        (Method::GET | Method::HEAD, "/api/v1/alerts") => {
            json(&stats.alerts_since(num(&q, "since", 0u64)))
        }
        (Method::GET | Method::HEAD, p @ ("/api/v1/history/series" | "/api/v1/history/alerts")) => {
            let Some(hpath) = state
                .engine
                .history_path()
                .map(std::path::Path::to_path_buf)
            else {
                return error(StatusCode::NOT_FOUND, "historique désactivé");
            };
            let is_series = p.ends_with("series");
            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
                let r = HistoryReader::open(&hpath)?;
                let now = now_ms();
                if is_series {
                    let hours: i64 = num(&q, "hours", 24i64).clamp(1, 24 * 400);
                    let step: i64 = num(&q, "step", 60i64).clamp(1, 1440);
                    let series = r.series(now - hours * 3_600_000, now, step)?;
                    let totals = r.totals(now - hours * 3_600_000, now)?;
                    Ok(serde_json::json!({ "series": series, "totals": totals }))
                } else {
                    let limit = num(&q, "limit", 100usize).min(10_000);
                    let since = q.get("since_ms").and_then(|v| v.parse().ok());
                    Ok(serde_json::to_value(r.alerts(limit, since)?)?)
                }
            })
            .await;
            match res {
                Ok(Ok(v)) => json(&v),
                Ok(Err(e)) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
                Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (Method::GET | Method::HEAD, "/api/v1/config") => {
            let cfg = state.config.read().clone();
            let ca_cert = state.paths.ca_dir(&cfg.tls).join("ferrox-ca.pem");
            let rules_file = state.paths.rules_file(&cfg.detect);
            let restart_needed = state.initial_config.restart_needed(&cfg);
            json(&serde_json::json!({
                "config": cfg.masked(),
                "config_file": state.paths.config_file.display().to_string(),
                "data_dir": state.paths.data_dir.display().to_string(),
                "ca_exists": ca_cert.exists(),
                "ca_path": ca_cert.display().to_string(),
                "rules_file": rules_file.display().to_string(),
                "restart_needed": restart_needed,
            }))
        }
        (Method::PUT, "/api/v1/config") => {
            let body = match read_body(req).await {
                Ok(b) => b,
                Err((st, msg)) => return error(st, &msg),
            };
            let mut next: Config = match serde_json::from_slice(&body) {
                Ok(c) => c,
                Err(e) => return error(StatusCode::BAD_REQUEST, &format!("JSON invalide : {e}")),
            };
            // Un secret renvoyé masqué par la console n'a pas été modifié.
            next.unmask_from(&state.config.read());
            if let Err(e) = check_config(&next) {
                return error(StatusCode::BAD_REQUEST, &e.to_string());
            }
            if let Err(e) = next.save(&state.paths.config_file) {
                return error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("sauvegarde impossible : {e}"),
                );
            }
            state.engine.apply_live(&next);
            let report = state.engine.reload_filter(&next.filter);
            state.engine.reload_rules();
            let restart_needed = state.initial_config.restart_needed(&next);
            *state.config.write() = next;
            json(&serde_json::json!({
                "ok": true,
                "restart_needed": restart_needed,
                "filter_domains": report.total_domains,
                "filter_errors": report.errors,
            }))
        }
        (Method::POST, "/api/v1/filter/update-lists") => {
            let filter_cfg = state.config.read().filter.clone();
            let results = ferrox_core::filter::lists::update_lists(&filter_cfg, &state.paths).await;
            let report = state.engine.reload_filter(&filter_cfg);
            json(&serde_json::json!({
                "results": results,
                "total_domains": report.total_domains,
                "errors": report.errors,
            }))
        }
        (Method::POST, "/api/v1/filter/reload") => {
            let filter_cfg = state.config.read().filter.clone();
            let report = state.engine.reload_filter(&filter_cfg);
            json(&serde_json::json!({
                "total_domains": report.total_domains,
                "errors": report.errors,
            }))
        }
        (Method::GET | Method::HEAD, "/api/v1/rules") => {
            let rules_file = {
                let cfg = state.config.read();
                state.paths.rules_file(&cfg.detect)
            };
            let content = std::fs::read_to_string(&rules_file).unwrap_or_default();
            let (summaries, err) = if content.trim().is_empty() {
                (Vec::new(), None)
            } else {
                match RuleSet::parse(&content) {
                    Ok(set) => {
                        let list = set
                            .rules
                            .into_iter()
                            .map(|r| RuleSummary {
                                id: r.def.id,
                                name: r.def.name,
                                enabled: r.def.enabled,
                                severity: r.severity.label().to_string(),
                                description: r.def.description,
                            })
                            .collect();
                        (list, None)
                    }
                    Err(e) => (Vec::new(), Some(e)),
                }
            };
            json(&serde_json::json!({
                "path": rules_file.display().to_string(),
                "content": content,
                "rules": summaries,
                "error": err,
            }))
        }
        (Method::PUT, "/api/v1/rules") => {
            let body = match read_body(req).await {
                Ok(b) => b,
                Err((st, msg)) => return error(st, &msg),
            };
            let payload: RulesUpdate = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => return error(StatusCode::BAD_REQUEST, &format!("JSON invalide : {e}")),
            };
            let parsed = match RuleSet::parse(&payload.content) {
                Ok(s) => s,
                Err(e) => {
                    return error(StatusCode::BAD_REQUEST, &format!("règles invalides : {e}"))
                }
            };
            let rules_file = {
                let cfg = state.config.read();
                state.paths.rules_file(&cfg.detect)
            };
            if let Some(parent) = rules_file.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
                }
            }
            if let Err(e) = std::fs::write(&rules_file, &payload.content) {
                return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
            }
            state.engine.reload_rules();
            json(&serde_json::json!({
                "ok": true,
                "enabled": parsed.enabled(),
                "total": parsed.rules.len(),
            }))
        }
        (Method::POST, "/api/v1/rules/reload") => {
            state.engine.reload_rules();
            json(&serde_json::json!({ "ok": true }))
        }
        (Method::POST, "/api/v1/ca/generate") => {
            let cfg = state.config.read().clone();
            match ferrox_core::ensure_ca(&cfg, &state.paths) {
                Ok(p) => json(&serde_json::json!({
                    "ok": true,
                    "path": p.display().to_string(),
                })),
                Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (Method::POST, "/api/v1/ca/renew") => {
            let cfg = state.config.read().clone();
            match ferrox_core::renew_ca(&cfg, &state.paths) {
                Ok(p) => json(&serde_json::json!({
                    "ok": true,
                    "path": p.display().to_string(),
                })),
                Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (Method::GET | Method::HEAD, "/api/v1/ca/download") => {
            let ca_cert = {
                let cfg = state.config.read();
                state.paths.ca_dir(&cfg.tls).join("ferrox-ca.pem")
            };
            match std::fs::read(&ca_cert) {
                Ok(pem) => {
                    let mut r = reply(StatusCode::OK, "application/x-pem-file", pem);
                    r.headers_mut().insert(
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=\"ferrox-ca.pem\""),
                    );
                    r
                }
                Err(_) => error(StatusCode::NOT_FOUND, "certificat CA introuvable"),
            }
        }
        (Method::GET | Method::HEAD, "/api/v1/pac") => {
            let listen = state.config.read().proxy.listen.clone();
            let pac = ferrox_core::proxy::pac_script(&listen);
            let mut r = reply(
                StatusCode::OK,
                "application/x-ns-proxy-autoconfig; charset=utf-8",
                pac,
            );
            r.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"proxy.pac\""),
            );
            r
        }
        _ => error(StatusCode::NOT_FOUND, "chemin inconnu"),
    }
}

pub async fn serve(listener: TcpListener, state: Arc<WebState>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        if !client_allowed(peer.ip(), &state.allow) {
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(route(req, state).await) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

pub fn parse_listen(addr: &str) -> anyhow::Result<SocketAddr> {
    use std::net::ToSocketAddrs;
    addr.to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("adresse web invalide « {addr} » : {e}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("adresse web invalide : {addr}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_check() {
        let h = HeaderValue::from_static("Bearer s3cret");
        assert!(token_ok("s3cret", Some(&h)));
        assert!(!token_ok("wrong", Some(&h)));
        assert!(!token_ok("s3cret", None));
    }

    #[test]
    fn config_api_never_returns_secrets() {
        use ferrox_core::config::{ProxyAuth, SECRET_MASK};
        use std::io::{Read, Write};

        let dir = std::env::temp_dir().join(format!("ferrox-web-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths {
            config_file: dir.join("config.toml"),
            data_dir: dir.clone(),
        };
        let mut cfg = Config::default();
        cfg.proxy.enabled = false;
        cfg.dns.enabled = false;
        cfg.filter.lists.clear();
        cfg.proxy.auth = Some(ProxyAuth {
            user: "alice".into(),
            password: "mdp-du-proxy".into(),
        });
        cfg.api.token = Some("jeton-secret".into());
        let state = Arc::new(WebState {
            engine: Engine::start(&cfg, &paths).unwrap(),
            config: RwLock::new(cfg.clone()),
            initial_config: cfg.clone(),
            paths: paths.clone(),
            allow: ferrox_core::access::loopback(),
            token: cfg.api.token.clone(),
        });
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = listener.local_addr().unwrap();
        rt.spawn(serve(listener, state));

        let call = |method: &str, body: &str| {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(
                s,
                "{method} /api/v1/config HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
                 Authorization: Bearer jeton-secret\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            assert!(out.starts_with("HTTP/1.1 200"), "{out}");
            out.split_once("\r\n\r\n").unwrap().1.to_string()
        };

        let got = call("GET", "");
        assert!(!got.contains("mdp-du-proxy") && !got.contains("jeton-secret"));
        assert!(got.contains(SECRET_MASK));

        // La console renvoie la configuration masquée : les secrets enregistrés restent.
        let doc: serde_json::Value = serde_json::from_str(&got).unwrap();
        call("PUT", &doc["config"].to_string());
        let saved = Config::load(&paths.config_file).unwrap();
        assert_eq!(saved.proxy.auth.unwrap().password, "mdp-du-proxy");
        assert_eq!(saved.api.token.as_deref(), Some("jeton-secret"));
        drop(rt);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn icons_embedded() {
        for name in [
            "overview", "traffic", "dns", "alert", "history", "rules", "filter", "settings", "sun",
            "moon", "search",
        ] {
            assert!(icon_svg(name).is_some(), "missing icon {name}");
        }
        assert!(icon_svg("nonexistent").is_none());
        for name in [
            "rust",
            "sqlite",
            "javascript",
            "html5",
            "css",
            "github",
            "whatsapp",
            "linkedin",
        ] {
            assert!(brand_svg(name).is_some(), "missing brand logo {name}");
        }
        assert!(brand_svg("../server").is_none());
    }

    #[test]
    fn listen_addr_parses() {
        assert!(parse_listen("127.0.0.1:8080").is_ok());
        assert!(parse_listen("invalid:port").is_err());
    }
}
