//! Fixed, offline indicator populations; see docs/indicators.md.
use std::{
    hint::black_box,
    net::{IpAddr, Ipv4Addr},
};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use rulec::indicator::{IndicatorKind, IndicatorMatcher, Record, from_records};

fn population(kind: IndicatorKind, count: u32) -> rulec::indicator::IndicatorBundle {
    from_records(
        b"rulec-indicator-benchmark-v1",
        (0..count).map(|index| Record {
            kind,
            value: match kind {
                IndicatorKind::Domain => format!("d{index:06}.example.com"),
                IndicatorKind::Url => format!("http://u{index:06}.example.com/a?q={index}"),
                IndicatorKind::IpNetwork => {
                    format!("{}/24", Ipv4Addr::from(0x0b00_0000 + index * 256))
                }
                _ => unreachable!("the benchmark uses three fixed kinds"),
            },
            score: Some(i64::from(index % 101)),
            reference: Some(format!("row-{index}")),
            framework: None,
            actor: None,
            source: None,
            source_url: None,
            review_by: None,
        }),
        None,
    )
    .expect("fixed benchmark records are accepted")
    .bundle
}

enum Observation {
    Domain(String),
    Url(String, String),
    Ip(IpAddr),
}

fn matches(matcher: &IndicatorMatcher<'_>, observation: &Observation) -> usize {
    match observation {
        Observation::Domain(domain) => matcher.match_domain(domain).len(),
        Observation::Url(host, uri) => usize::from(matcher.match_http_url(host, uri).is_some()),
        Observation::Ip(address) => matcher.match_ip(*address).len(),
    }
}

fn indicators(c: &mut Criterion) {
    for (kind, count) in [
        (IndicatorKind::Domain, 150_000),
        (IndicatorKind::Url, 50_000),
        (IndicatorKind::IpNetwork, 20_000),
    ] {
        let bundle = population(kind, count);
        assert_eq!(
            bundle.indicators().len(),
            usize::try_from(count).expect("population fits usize")
        );
        let matcher = bundle.matcher();
        let observations = [
            0,
            count / 3,
            count / 2,
            count - 1,
            count,
            count + 1,
            count + 2,
            count + 3,
        ]
        .map(|index| match kind {
            IndicatorKind::Domain => Observation::Domain(format!("sub.d{index:06}.example.com")),
            IndicatorKind::Url => Observation::Url(
                format!("u{index:06}.EXAMPLE.COM:80"),
                format!("/a?q={index}"),
            ),
            IndicatorKind::IpNetwork => {
                Observation::Ip(Ipv4Addr::from(0x0b00_0001 + index * 256).into())
            }
            _ => unreachable!("the benchmark uses three fixed kinds"),
        });
        for (index, observation) in observations.iter().enumerate() {
            assert_eq!(matches(&matcher, observation), usize::from(index < 4));
        }
        let mut group = c.benchmark_group(format!("indicators/{}_{count}", kind.name()));
        group.throughput(Throughput::Elements(8));
        group.bench_function("observations", |b| {
            b.iter(|| {
                for observation in &observations {
                    black_box(matches(&matcher, black_box(observation)));
                }
            })
        });
        group.finish();
    }
}

criterion_group!(benches, indicators);
criterion_main!(benches);
