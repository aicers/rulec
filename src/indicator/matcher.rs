use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
};

use super::{Indicator, IndicatorBundle, IndicatorKind, normalize};
use crate::Cidr;

/// A reusable lookup index borrowing its bundle's normalized indicators.
///
/// IP tables are indexed by prefix length; domains walk parents at dot
/// boundaries; URL, JA3, SHA-256 and User-Agent use exact-match hash sets
/// with metadata.
/// Invalid observations return an empty result. Every result borrows the
/// matching *list indicator*, including its original score and reference.
#[derive(Debug)]
pub struct IndicatorMatcher<'a> {
    ipv4: BTreeMap<u8, HashMap<IpAddr, &'a Indicator>>,
    ipv6: BTreeMap<u8, HashMap<IpAddr, &'a Indicator>>,
    domains: HashMap<&'a str, &'a Indicator>,
    urls: HashMap<&'a str, &'a Indicator>,
    ja3: HashMap<&'a str, &'a Indicator>,
    sha256: HashMap<&'a str, &'a Indicator>,
    agents: HashMap<&'a str, &'a Indicator>,
}

impl<'a> IndicatorMatcher<'a> {
    pub(super) fn new(bundle: &'a IndicatorBundle) -> Self {
        let mut matcher = Self {
            ipv4: BTreeMap::new(),
            ipv6: BTreeMap::new(),
            domains: HashMap::new(),
            urls: HashMap::new(),
            ja3: HashMap::new(),
            sha256: HashMap::new(),
            agents: HashMap::new(),
        };
        for indicator in bundle.indicators() {
            match indicator.kind {
                IndicatorKind::IpNetwork => {
                    if let Ok(cidr) = indicator.value.parse::<Cidr>() {
                        let table = if cidr.network().is_ipv4() {
                            &mut matcher.ipv4
                        } else {
                            &mut matcher.ipv6
                        };
                        table
                            .entry(cidr.prefix())
                            .or_default()
                            .insert(cidr.network(), indicator);
                    }
                }
                IndicatorKind::Domain => {
                    matcher.domains.insert(&indicator.value, indicator);
                }
                IndicatorKind::Url => {
                    matcher.urls.insert(&indicator.value, indicator);
                }
                IndicatorKind::Ja3 => {
                    matcher.ja3.insert(&indicator.value, indicator);
                }
                IndicatorKind::Sha256 => {
                    matcher.sha256.insert(&indicator.value, indicator);
                }
                IndicatorKind::UserAgent => {
                    matcher.agents.insert(&indicator.value, indicator);
                }
            }
        }
        matcher
    }

    /// Returns every matching list CIDR, in increasing prefix-length order.
    #[must_use]
    pub fn match_ip(&self, address: IpAddr) -> Vec<&'a Indicator> {
        let table = if address.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        table
            .iter()
            .filter_map(|(prefix, networks)| {
                let cidr = Cidr::new(address, *prefix).ok()?;
                networks.get(&cidr.network()).copied()
            })
            .collect()
    }

    /// Normalizes an observed domain and returns matching parents, most specific first.
    ///
    /// Public-suffix rejection applies only when loading indicators, so an
    /// observed public suffix can still match a stored parent domain.
    /// Normalization removes a trailing dot even when IDNA conversion produces it.
    #[must_use]
    pub fn match_domain(&self, observed: &str) -> Vec<&'a Indicator> {
        let Some(normalized) = normalize::domain_name(observed) else {
            return Vec::new();
        };
        let mut domain = normalized.as_str();
        let mut matched = Vec::new();
        loop {
            if let Some(indicator) = self.domains.get(domain) {
                matched.push(*indicator);
            }
            let Some((_, parent)) = domain.split_once('.') else {
                break;
            };
            domain = parent;
        }
        matched
    }

    /// Removes an HTTP Host port, normalizes its name and returns matching domains.
    ///
    /// Uses the same observation normalization and parent lookup as [`Self::match_domain`].
    #[must_use]
    pub fn match_http_domain(&self, host: &str) -> Vec<&'a Indicator> {
        normalize::authority(host).map_or_else(Vec::new, |(host, _)| self.match_domain(&host))
    }

    /// Normalizes HTTP Host and request target and returns an exact list URL.
    ///
    /// Absolute HTTP(S) targets override Host. Relative targets remove Host port
    /// 80. Both use indicator host policy and the existing URI normalizer.
    /// Empty ports are treated as omitted in Host and absolute targets.
    #[must_use]
    pub fn match_http_url(&self, host: &str, uri: &str) -> Option<&'a Indicator> {
        self.urls
            .get(normalize::http_url(host, uri)?.as_str())
            .copied()
    }

    /// Normalizes an observed JA3 and returns its exact list indicator.
    #[must_use]
    pub fn match_ja3(&self, observed: &str) -> Option<&'a Indicator> {
        self.ja3
            .get(
                normalize::exact(IndicatorKind::Ja3, observed)
                    .ok()?
                    .as_str(),
            )
            .copied()
    }

    /// Normalizes an observed SHA-256 digest and returns its exact list indicator.
    ///
    /// Trims surrounding whitespace and lowercases exactly 64 ASCII hex digits.
    /// Invalid observations, including hash prefixes, return `None`.
    #[must_use]
    pub fn match_sha256(&self, observed: &str) -> Option<&'a Indicator> {
        self.sha256
            .get(
                normalize::exact(IndicatorKind::Sha256, observed)
                    .ok()?
                    .as_str(),
            )
            .copied()
    }

    /// Trims an observed User-Agent and returns its case-sensitive exact indicator.
    #[must_use]
    pub fn match_user_agent(&self, observed: &str) -> Option<&'a Indicator> {
        self.agents.get(observed.trim()).copied()
    }
}
