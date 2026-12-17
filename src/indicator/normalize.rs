use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::OnceLock,
};

use publicsuffix::{List, Psl};
use url::Host;

use super::{DiscardReason, IndicatorKind};
use crate::Cidr;

static PSL: OnceLock<List> = OnceLock::new();
static FORBIDDEN: OnceLock<Vec<Cidr>> = OnceLock::new();

pub(super) fn forbidden() -> &'static [Cidr] {
    FORBIDDEN.get_or_init(|| {
        let mut networks = Vec::new();
        for bytes in [
            include_bytes!("../../data/indicators/iana-ipv4-special-registry.csv").as_slice(),
            include_bytes!("../../data/indicators/iana-ipv6-special-registry.csv").as_slice(),
        ] {
            for row in csv::Reader::from_reader(bytes).records() {
                let row = row.expect("the vendored IANA snapshots are valid CSV");
                let blocks = row
                    .get(0)
                    .expect("the IANA snapshots have an address-block column");
                for block in blocks.split(',') {
                    let block = block
                        .split_whitespace()
                        .next()
                        .expect("IANA address blocks are nonempty");
                    networks.push(
                        block
                            .parse()
                            .expect("vendored IANA address blocks are valid CIDRs"),
                    );
                }
            }
        }
        networks.extend(
            ["224.0.0.0/4", "ff00::/8"]
                .map(|cidr| cidr.parse::<Cidr>().expect("multicast CIDRs are valid")),
        );
        networks
    })
}

pub(super) fn check_network(network: Cidr) -> Result<String, DiscardReason> {
    let minimum = if network.network().is_ipv4() { 8 } else { 32 };
    if network.prefix() < minimum {
        return Err(DiscardReason::TooBroad);
    }
    if forbidden().iter().any(|blocked| {
        blocked.network().is_ipv4() == network.network().is_ipv4()
            && (blocked.contains(network.network()) || network.contains(blocked.network()))
    }) {
        return Err(DiscardReason::ForbiddenIndicator);
    }
    Ok(network.to_string())
}

pub(super) fn networks(value: &str) -> Option<Vec<Cidr>> {
    let value = value.trim();
    if let Some((first, last)) = value.split_once('-') {
        let (first, last) = (
            first.trim().parse::<IpAddr>().ok()?,
            last.trim().parse::<IpAddr>().ok()?,
        );
        if first.is_ipv4() != last.is_ipv4() {
            return None;
        }
        let (mut start, end, bits) = match (first, last) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u128::from(u32::from(a)), u128::from(u32::from(b)), 32_u32)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128_u32),
            _ => return None,
        };
        if start > end {
            return None;
        }
        let mut result = Vec::new();
        loop {
            let alignment = start.trailing_zeros().min(bits);
            // end - start can be u128::MAX, so compute floor(log2(length))
            // without adding one to that maximum.
            let remaining = end - start;
            let capacity = if remaining == u128::MAX {
                128
            } else {
                (remaining + 1).ilog2()
            };
            let host_bits = alignment.min(capacity);
            let address = if bits == 32 {
                IpAddr::V4(Ipv4Addr::from(u32::try_from(start).ok()?))
            } else {
                IpAddr::V6(Ipv6Addr::from(start))
            };
            result.push(Cidr::new(address, u8::try_from(bits - host_bits).ok()?).ok()?);
            let Some(next) = 1_u128
                .checked_shl(host_bits)
                .and_then(|step| start.checked_add(step))
            else {
                break;
            };
            if next > end {
                break;
            }
            start = next;
        }
        return Some(result);
    }
    let cidr = value.parse::<Cidr>().ok().or_else(|| {
        value
            .parse::<SocketAddr>()
            .ok()
            .and_then(|socket| Cidr::new(socket.ip(), if socket.is_ipv4() { 32 } else { 128 }).ok())
    })?;
    Some(vec![cidr])
}

fn host(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() {
        return None;
    }
    match Host::parse(value).ok()? {
        Host::Ipv4(address) => Some(address.to_string()),
        Host::Ipv6(address) => Some(format!("[{address}]")),
        Host::Domain(domain) => {
            let domain = domain.strip_suffix('.').unwrap_or(&domain);
            if domain.len() > 253
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            {
                None
            } else {
                Some(domain.to_ascii_lowercase())
            }
        }
    }
}

pub(super) fn domain_name(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_prefix("*.").unwrap_or(value);
    host(value)
}

fn domain(value: &str) -> Result<String, DiscardReason> {
    let normalized = domain_name(value).ok_or(DiscardReason::KindMismatch)?;
    if normalized.parse::<IpAddr>().is_ok()
        || normalized.starts_with('[')
        || !normalized.contains('.')
    {
        return Err(DiscardReason::ForbiddenDomain);
    }
    let psl = PSL.get_or_init(|| {
        List::from_bytes(include_bytes!(
            "../../data/indicators/public_suffix_list.dat"
        ))
        .expect("the vendored ICANN and PRIVATE PSL snapshot is valid")
    });
    if psl
        .suffix(normalized.as_bytes())
        .is_some_and(|suffix| suffix.as_bytes() == normalized.as_bytes())
    {
        return Err(DiscardReason::ForbiddenDomain);
    }
    Ok(normalized)
}

pub(super) fn authority(value: &str) -> Option<(String, Option<u16>)> {
    let value = value.trim();
    let (hostname, port) = if value.starts_with('[') {
        let end = value.find(']')? + 1;
        (value.get(..end)?, value.get(end..)?)
    } else if let Some((name, _)) = value.rsplit_once(':') {
        if name.contains(':') {
            return None;
        }
        (name, value.get(name.len()..)?)
    } else {
        (value, "")
    };
    let port = if port.is_empty() || port == ":" {
        None
    } else {
        let port = port.strip_prefix(':')?;
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Some(port.parse().ok()?)
    };
    Some((host(hostname)?, port))
}

fn url_value(host: String, port: Option<u16>, uri: &str) -> String {
    let uri = uri.split('#').next().unwrap_or_default();
    let uri = if uri.is_empty() || uri.starts_with('?') {
        format!("/{uri}")
    } else {
        uri.to_owned()
    };
    let normalized = crate::normalize_uri(uri.as_bytes());
    let mut value = host;
    if let Some(port) = port {
        value.push(':');
        value.push_str(&port.to_string());
    }
    // An empty path can also result from dot-segment removal (e.g. /..).
    if normalized.is_empty() || normalized.first() == Some(&b'?') {
        value.push('/');
    }
    value.extend(normalized.into_iter().map(char::from));
    value
}

pub(super) fn absolute_url(value: &str) -> Option<String> {
    let (scheme, rest) = value.trim().split_once("://")?;
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80
    } else if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority_text = rest.get(..end)?.rsplit('@').next()?;
    let (host, port) = authority(authority_text)?;
    Some(url_value(
        host,
        port.filter(|port| *port != default_port),
        rest.get(end..)?,
    ))
}

pub(super) fn http_url(host_header: &str, uri: &str) -> Option<String> {
    // A colon in a query or fragment does not introduce a URI scheme.
    if uri
        .find([':', '/', '?', '#'])
        .is_some_and(|end| uri.as_bytes().get(end) == Some(&b':'))
    {
        return absolute_url(uri);
    }
    let (host, port) = authority(host_header)?;
    Some(url_value(host, port.filter(|port| *port != 80), uri))
}

pub(super) fn exact(kind: IndicatorKind, value: &str) -> Result<String, DiscardReason> {
    let value = value.trim();
    match kind {
        IndicatorKind::Domain => domain(value),
        IndicatorKind::Url => absolute_url(value).ok_or(DiscardReason::KindMismatch),
        IndicatorKind::Ja3
            if value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Ok(value.to_ascii_lowercase())
        }
        IndicatorKind::Sha256
            if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Ok(value.to_ascii_lowercase())
        }
        IndicatorKind::UserAgent => Ok(value.to_owned()),
        _ => Err(DiscardReason::KindMismatch),
    }
}
