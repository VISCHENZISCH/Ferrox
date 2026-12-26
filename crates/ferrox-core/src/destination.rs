//! Destinations autorisées : empêche un client de joindre, à travers le proxy, la machine
//! Ferrox ou un réseau interne.
//!
//! Le contrôle porte sur l'adresse obtenue **après** la résolution du nom, et la connexion
//! se fait vers cette même adresse : un nom public qui pointe vers `10.0.0.5` est refusé,
//! et une seconde réponse DNS différente ne change rien.

use crate::access::Cidr;
use hyper_util::client::legacy::connect::dns::Name;
use std::error::Error;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// Destination refusée : toutes ses adresses sont internes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InternalDestination;

impl std::fmt::Display for InternalDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("adresse interne non autorisée")
    }
}

impl Error for InternalDestination {}

/// Vrai si l'erreur, ou l'une de ses causes, est un refus de destination interne.
pub fn is_internal_refusal(e: &(dyn Error + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(e) = cur {
        if e.is::<InternalDestination>() {
            return true;
        }
        cur = e.source();
    }
    false
}

#[derive(Clone, Debug)]
pub struct DestinationPolicy {
    block_internal: bool,
    allow_internal: Arc<[Cidr]>,
}

impl DestinationPolicy {
    pub fn new(block_internal: bool, allow_internal: Vec<Cidr>) -> Self {
        Self {
            block_internal,
            allow_internal: allow_internal.into(),
        }
    }

    pub fn permits(&self, ip: IpAddr) -> bool {
        !self.block_internal
            || !is_internal(ip)
            || self.allow_internal.iter().any(|c| c.contains(ip))
    }

    /// Hôte écrit directement comme une adresse (avec ou sans crochets) et refusé.
    /// Un nom renvoie `false` : il est contrôlé à la résolution.
    pub fn refuses_literal(&self, host: &str) -> bool {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .is_ok_and(|ip| !self.permits(ip))
    }

    /// Résout un hôte et ne garde que les adresses permises.
    pub async fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, Box<dyn Error + Send + Sync>> {
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        if found.is_empty() {
            return Err("aucune adresse pour cet hôte".into());
        }
        let kept: Vec<SocketAddr> = found.into_iter().filter(|a| self.permits(a.ip())).collect();
        if kept.is_empty() {
            return Err(Box::new(InternalDestination));
        }
        Ok(kept)
    }
}

/// Résolveur du client HTTP amont, soumis à la même règle que les tunnels.
#[derive(Clone)]
pub struct GuardedResolver(pub DestinationPolicy);

impl tower_service::Service<Name> for GuardedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = Box<dyn Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let policy = self.0.clone();
        Box::pin(async move { Ok(policy.resolve(name.as_str(), 0).await?.into_iter()) })
    }
}

/// Adresse qui ne désigne pas une machine d'Internet : boucle locale, réseau privé,
/// lien local (métadonnées des hébergeurs), CGNAT, multidiffusion, plages réservées.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => internal_v4(a),
        IpAddr::V6(a) => internal_v6(a),
    }
}

fn internal_v4(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_multicast()
        || o0 == 0
        || o0 >= 240
        || (o0 == 100 && (64..128).contains(&o1))
        || (o0, o1, o2) == (192, 0, 0)
        || (o0 == 198 && (18..20).contains(&o1))
}

fn internal_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let v4 = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        internal_v4(Ipv4Addr::new(a, b, c, d))
    };
    // `::`, `::1` et l'ancienne forme `::a.b.c.d`.
    s[..6] == [0; 6]
        || a.is_multicast()
        || s[0] & 0xfe00 == 0xfc00 // fc00::/7, privé
        || s[0] & 0xff80 == 0xfe80 // fe80::/10 et fec0::/10, lien et site locaux
        // Adresses IPv4 transportées : NAT64 et 6to4.
        || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && v4(s[6], s[7]))
        || s[..3] == [0x64, 0xff9b, 1]
        || (s[0] == 0x2002 && v4(s[1], s[2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_ranges() {
        for ip in [
            "0.0.0.0",
            "10.10.20.20",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:10.0.0.1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::a0a:1414",
            "2002:7f00:1::",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "2606:4700::1111",
            "64:ff9b::101:101",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn exceptions_and_switch() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let p = DestinationPolicy::new(true, vec![Cidr::parse("192.168.1.0/24").unwrap()]);
        assert!(p.permits(ip("192.168.1.10")));
        assert!(!p.permits(ip("192.168.2.10")));
        assert!(p.refuses_literal("[::1]") && p.refuses_literal("10.0.0.1"));
        assert!(!p.refuses_literal("example.com") && !p.refuses_literal("1.1.1.1"));
        assert!(DestinationPolicy::new(false, vec![]).permits(ip("127.0.0.1")));
    }

    #[test]
    fn names_are_checked_after_resolution() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let p = DestinationPolicy::new(true, vec![]);
        let e = rt.block_on(p.resolve("localhost", 80)).unwrap_err();
        assert!(is_internal_refusal(e.as_ref()));
    }
}
