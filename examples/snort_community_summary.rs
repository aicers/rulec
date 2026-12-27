//! Converts a caller-supplied local archive; never downloads a rule set.
use std::{collections::BTreeMap, error::Error};

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("expected a local Snort Community archive path")?;
    let bytes = std::fs::read(&path).map_err(|error| format!("reading {path}: {error}"))?;
    let converted = rulec::convert_snort_community(&bytes, &rulec::Blocklist::builtin()?)?;
    let mut severity = BTreeMap::new();
    for rule in &converted.rules {
        *severity
            .entry(rule.severity().unwrap_or("unset"))
            .or_insert(0) += 1;
    }
    println!("version: {}", converted.summary.source_version.version);
    println!("accepted: {} {severity:?}", converted.rules.len());
    for (reason, ids) in converted.summary.dropped {
        println!("{reason}: {}", ids.len());
    }
    Ok(())
}
