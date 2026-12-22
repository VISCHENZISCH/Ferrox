//! ferrox-web : serveur web autonome et interface d'administration de Ferrox.
//!
//!   ferrox-web [-c fichier.toml] [-w 127.0.0.1:8080]

use ferrox_core::access::parse_allow;
use ferrox_core::{Config, Engine, Paths};
use ferrox_web::server::{parse_listen, serve, WebState};
use parking_lot::RwLock;
use std::sync::Arc;
use tokio::net::TcpListener;

fn usage() -> ! {
    eprintln!(
        "ferrox-web {} : proxy web/DNS et interface d'administration web\n\n\
         usage : ferrox-web [-c config.toml] [-w 127.0.0.1:8080]\n\n\
         options :\n\
         \x20 -c, --config <fichier>   fichier de configuration TOML\n\
         \x20 -w, --web-listen <addr>  adresse d'écoute de l'interface web (défaut : 127.0.0.1:8080)\n\
         \x20 -h, --help               affiche cette aide\n\
         \x20 -V, --version            affiche la version\n\n\
         configuration par défaut : {}",
        env!("CARGO_PKG_VERSION"),
        Paths::default_for_platform().config_file.display()
    );
    std::process::exit(2)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let mut args = std::env::args().skip(1);
    let mut paths = Paths::default_for_platform();
    let mut web_listen = "127.0.0.1:8080".to_string();

    while let Some(a) = args.next() {
        match a.as_str() {
            "-c" | "--config" => paths = Paths::with_config(args.next().unwrap_or_else(|| usage())),
            "-w" | "--web-listen" => web_listen = args.next().unwrap_or_else(|| usage()),
            "-h" | "--help" => usage(),
            "-V" | "--version" => {
                println!("ferrox-web {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => usage(),
        }
    }

    let cfg = Config::load_or_init(&paths.config_file)?;
    let allow = parse_allow(&cfg.api.allow, "web")?;
    let listen_addr = parse_listen(&web_listen)?;

    let engine = Engine::start(&cfg, &paths)?;
    for (kind, addr) in &engine.listeners {
        eprintln!("écoute {kind:<16} {addr}");
    }

    let state = Arc::new(WebState {
        engine,
        config: RwLock::new(cfg.clone()),
        initial_config: cfg.clone(),
        paths,
        allow,
        token: cfg.api.token.clone(),
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let state_srv = Arc::clone(&state);
    let res = rt.block_on(async move {
        let listener = TcpListener::bind(listen_addr).await?;
        let bound = listener.local_addr()?;
        eprintln!("interface web    http://{bound}/");
        tokio::select! {
            _ = serve(listener, state_srv) => {}
            _ = shutdown_signal() => {
                eprintln!("\narrêt en cours…");
            }
        }
        Ok::<_, anyhow::Error>(())
    });

    rt.shutdown_timeout(std::time::Duration::from_millis(500));
    drop(state);
    res
}
