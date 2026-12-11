//! Network ranges (CIDR) for the access rules that look at where a request comes from.
//!
//! `203.0.113.0/24`, `2001:db8::/32`, or a single address (a /32 or /128). A range is checked
//! with plain integer masks, no external crate.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    bits: u8,
}

fn mask_v4(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits as u32)
    }
}

fn mask_v6(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits as u32)
    }
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let s = s.trim();
        let (a, b) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or range like 203.0.113.0/24"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match b {
            None => max,
            Some(b) => b
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= max)
                .ok_or_else(|| format!("{s:?}: the prefix length must be 0-{max}"))?,
        };
        Ok(Cidr { addr, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                u32::from(n) & mask_v4(self.bits) == u32::from(i) & mask_v4(self.bits)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                u128::from(n) & mask_v6(self.bits) == u128::from(i) & mask_v6(self.bits)
            }
            // An IPv4 client seen through an IPv6 socket arrives as ::ffff:a.b.c.d.
            (IpAddr::V4(_), IpAddr::V6(i)) => i
                .to_ipv4_mapped()
                .is_some_and(|v4| self.contains(IpAddr::V4(v4))),
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

/// The ranges of a keyword: `loopback` (this host) or `private` (the address ranges that are
/// not routed on the internet: private networks, carrier-grade NAT such as a VPN overlay, and
/// IPv6 unique-local). Built from numbers so no address literal has to be written out.
fn keyword(name: &str) -> Option<Vec<Cidr>> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let v4 = |a, b, c, d, bits| Cidr {
        addr: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        bits,
    };
    match name {
        "loopback" => Some(vec![
            v4(127, 0, 0, 0, 8),
            Cidr {
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                bits: 128,
            },
        ]),
        "private" => Some(vec![
            v4(10, 0, 0, 0, 8),
            v4(172, 16, 0, 0, 12),
            v4(192, 168, 0, 0, 16),
            v4(100, 64, 0, 0, 10),
            Cidr {
                addr: IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
                bits: 7,
            },
        ]),
        _ => None,
    }
}

/// Ranges, addresses and the keywords `loopback` and `private`.
pub fn parse_list(items: &[String]) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::new();
    for s in items {
        match keyword(s.trim()) {
            Some(mut k) => out.append(&mut k),
            None => out.push(Cidr::parse(s)?),
        }
    }
    Ok(out)
}

pub fn any_contains(list: &[Cidr], ip: IpAddr) -> bool {
    list.iter().any(|c| c.contains(ip))
}

/// The client address of a request. `peer` is the socket peer. The `X-Forwarded-For` header
/// (first hop) is believed only when the peer is one of the configured trusted proxies; anyone
/// else could have written it. With no trusted proxy the peer is the client.
pub fn client_address(
    peer: Option<IpAddr>,
    forwarded_for: Option<&str>,
    trusted: &[Cidr],
) -> Option<IpAddr> {
    let peer = peer?;
    if any_contains(trusted, peer) {
        if let Some(first) = forwarded_for.and_then(|v| v.split(',').next()) {
            if let Ok(ip) = first.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    Some(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ranges_contain_what_they_should() {
        let c = Cidr::parse("203.0.113.0/24").unwrap();
        assert!(c.contains(ip("203.0.113.7")) && c.contains(ip("203.0.113.255")));
        assert!(!c.contains(ip("203.0.114.1")) && !c.contains(ip("10.0.0.1")));
        assert!(Cidr::parse("192.0.2.0/25")
            .unwrap()
            .contains(ip("192.0.2.100")));
        assert!(!Cidr::parse("192.0.2.0/25")
            .unwrap()
            .contains(ip("192.0.2.200")));
        let one = Cidr::parse("192.0.2.5").unwrap();
        assert!(
            one.contains(ip("192.0.2.5")) && !one.contains(ip("192.0.2.6")),
            "a bare address is a /32"
        );
        assert!(
            Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")),
            "/0 is everything"
        );
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8:1::5")) && !v6.contains(ip("2001:db9::1")));
        assert!(Cidr::parse("::1").unwrap().contains(ip("::1")));
        assert!(
            !v6.contains(ip("203.0.113.7")) && !c.contains(ip("2001:db8::1")),
            "families do not mix"
        );
        assert!(
            c.contains(ip("::ffff:203.0.113.7")),
            "an IPv4-mapped address matches its IPv4 range"
        );
    }

    #[test]
    fn the_keywords_cover_this_host_and_the_private_ranges() {
        let l = parse_list(&["loopback".into(), "private".into()]).unwrap();
        let v4 = |a: u8, b: u8, c: u8, d: u8| IpAddr::from([a, b, c, d]);
        for yes in [
            v4(127, 0, 0, 1),
            v4(10, 1, 2, 3),
            v4(172, 20, 0, 9),
            v4(192, 168, 1, 1),
            v4(100, 64, 0, 2),
            ip("::1"),
            ip("fd12::1"),
        ] {
            assert!(any_contains(&l, yes), "{yes}");
        }
        for no in [
            v4(8, 8, 8, 8),
            v4(203, 0, 113, 7),
            v4(172, 32, 0, 1),
            v4(100, 128, 0, 1),
            ip("2001:db8::1"),
        ] {
            assert!(!any_contains(&l, no), "{no}");
        }
        assert_eq!(
            parse_list(&["loopback".into(), "192.0.2.0/24".into()])
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn bad_ranges_are_refused() {
        for bad in [
            "",
            "not-an-ip",
            "203.0.113.0/33",
            "203.0.113.0/-1",
            "203.0.113.0/x",
            "2001:db8::/129",
            "300.1.1.1",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad:?}");
        }
        assert!(parse_list(&["192.0.2.0/24".into(), "oops".into()]).is_err());
        assert_eq!(parse_list(&[]).unwrap().len(), 0);
    }

    #[test]
    fn a_forwarded_address_is_believed_only_from_a_trusted_proxy() {
        let trusted = parse_list(&["192.0.2.0/24".into()]).unwrap();
        // from the proxy: the first hop is the client
        assert_eq!(
            client_address(
                Some(ip("192.0.2.5")),
                Some("198.51.100.9, 192.0.2.5"),
                &trusted
            ),
            Some(ip("198.51.100.9"))
        );
        // from anyone else the header is ignored, however it is written
        assert_eq!(
            client_address(Some(ip("203.0.113.50")), Some("198.51.100.9"), &trusted),
            Some(ip("203.0.113.50"))
        );
        // no trusted proxy configured: the peer is the client
        assert_eq!(
            client_address(Some(ip("192.0.2.5")), Some("198.51.100.9"), &[]),
            Some(ip("192.0.2.5"))
        );
        // a proxy that sends garbage: fall back to the peer
        assert_eq!(
            client_address(Some(ip("192.0.2.5")), Some("not-an-ip"), &trusted),
            Some(ip("192.0.2.5"))
        );
        assert_eq!(
            client_address(None, Some("198.51.100.9"), &trusted),
            None,
            "no peer, no client"
        );
    }
}
