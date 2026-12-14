//! Trusted reverse-proxy peers (exact IPs and CIDR ranges).

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Debug, Default)]
pub struct TrustedProxyPeers {
    pub exact: Vec<IpAddr>,
    pub networks: Vec<IpNet>,
}

impl TrustedProxyPeers {
    pub fn parse_csv(csv: &str) -> Self {
        let mut exact = Vec::new();
        let mut networks = Vec::new();
        for part in csv.split(',') {
            let s = part.trim();
            if s.is_empty() {
                continue;
            }
            if let Ok(net) = s.parse::<IpNet>() {
                networks.push(net);
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                exact.push(ip);
            }
        }
        Self { exact, networks }
    }

    pub fn is_trusted(&self, peer: IpAddr) -> bool {
        self.exact.contains(&peer) || self.networks.iter().any(|n| n.contains(&peer))
    }
}
