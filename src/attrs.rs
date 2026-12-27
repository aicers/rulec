//! The enumerated attributes of a rule.

use std::{fmt, str::FromStr};

use giganto_client::ingest::endpoint::OsFamily;
use serde::{Deserialize, Serialize};

/// The public rule set a rule comes from.
///
/// More sources may be added, so a `match` on it needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Source {
    /// ET Open (`et_open`).
    EtOpen,
    /// Snort Community (`snort_community`).
    SnortCommunity,
    /// The SigmaHQ rule set (`sigma_hq`).
    SigmaHq,
    /// The emerging-threats rules of SigmaHQ (`sigma_hq_emerging`).
    SigmaHqEmerging,
    /// Agentic attack detections (`agentic_attack_detections`).
    AgenticAttackDetections,
    /// YARA-Forge core (`yara_forge`).
    YaraForge,
}

impl Source {
    /// Returns the name of the source as a rule writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::YaraForge => "yara_forge",
            Self::EtOpen => "et_open",
            Self::SnortCommunity => "snort_community",
            Self::SigmaHq => "sigma_hq",
            Self::SigmaHqEmerging => "sigma_hq_emerging",
            Self::AgenticAttackDetections => "agentic_attack_detections",
        }
    }
}

/// The detection model a rule belongs to.
///
/// More models may be added, so a `match` on it needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Model {
    /// An ET Open signature (`EtSignature`).
    EtSignature,
    /// A Snort Community signature (`SnortSignature`).
    SnortSignature,
    /// An ET Open policy signature (`EtPolicySignature`).
    EtPolicySignature,
    /// A Sigma signature (`SigmaSignature`).
    SigmaSignature,
    /// An agentic attack signature (`AgenticAttackSignature`).
    AgenticAttackSignature,
    /// A byte-oriented YARA signature (`YaraSignature`).
    YaraSignature,
}

impl Model {
    /// Returns the name of the model as a rule writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::YaraSignature => "YaraSignature",
            Self::EtSignature => "EtSignature",
            Self::SnortSignature => "SnortSignature",
            Self::EtPolicySignature => "EtPolicySignature",
            Self::SigmaSignature => "SigmaSignature",
            Self::AgenticAttackSignature => "AgenticAttackSignature",
        }
    }

    /// Returns whether a rule of this model may come from `source`.
    #[must_use]
    pub fn pairs_with(self, source: Source) -> bool {
        match self {
            Self::YaraSignature => source == Source::YaraForge,
            Self::SnortSignature => source == Source::SnortCommunity,
            Self::EtSignature | Self::EtPolicySignature => source == Source::EtOpen,
            Self::AgenticAttackSignature => source == Source::AgenticAttackDetections,
            Self::SigmaSignature => {
                matches!(source, Source::SigmaHq | Source::SigmaHqEmerging)
            }
        }
    }
}

/// The OS a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    /// Windows (`windows`).
    Windows,
    /// Linux (`linux`).
    Linux,
    /// macOS (`macos`).
    Macos,
}

impl Os {
    /// Returns the name of the OS as a rule writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }

    /// Returns whether `family` is this OS. [`OsFamily::Other`] is no OS a
    /// rule names.
    #[must_use]
    pub fn is(self, family: &OsFamily) -> bool {
        matches!(
            (self, family),
            (Self::Windows, OsFamily::Windows)
                | (Self::Linux, OsFamily::Linux)
                | (Self::Macos, OsFamily::Macos)
        )
    }
}

/// An error parsing a [`Source`], [`Model`] or [`Os`] from its name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown {what} {name:?}")]
pub struct UnknownName {
    what: &'static str,
    name: String,
}

macro_rules! name_impls {
    ($ty:ident, $what:literal, [$($variant:ident),+]) => {
        impl FromStr for $ty {
            type Err = UnknownName;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $(
                    if s == Self::$variant.as_str() {
                        return Ok(Self::$variant);
                    }
                )+
                Err(UnknownName { what: $what, name: s.to_string() })
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

name_impls!(
    Source,
    "source",
    [
        YaraForge,
        EtOpen,
        SnortCommunity,
        SigmaHq,
        SigmaHqEmerging,
        AgenticAttackDetections
    ]
);
name_impls!(
    Model,
    "model",
    [
        YaraSignature,
        EtSignature,
        EtPolicySignature,
        SnortSignature,
        SigmaSignature,
        AgenticAttackSignature
    ]
);
name_impls!(Os, "OS", [Windows, Linux, Macos]);

// RawEventKind parses Giganto names but does not expose their string form.
pub(crate) fn kind_name(kind: giganto_client::RawEventKind) -> String {
    use giganto_client::RawEventKind;

    match kind {
        RawEventKind::WindowsEventLog => "endpoint_windows_event_log".into(),
        RawEventKind::Journald => "endpoint_journald".into(),
        RawEventKind::Auditd => "endpoint_auditd".into(),
        RawEventKind::HostState => "endpoint_host_state".into(),
        RawEventKind::Amsi => "endpoint_amsi".into(),
        RawEventKind::Etw => "endpoint_etw".into(),
        RawEventKind::MacosProcessExec => "endpoint_macos_process_exec".into(),
        RawEventKind::MacosProcessExit => "endpoint_macos_process_exit".into(),
        RawEventKind::MacosFile => "endpoint_macos_file".into(),
        RawEventKind::MacosNetwork => "endpoint_macos_network".into(),
        RawEventKind::MacosEvent => "endpoint_macos_event".into(),
        _ => {
            let mut name = String::new();
            for c in format!("{kind:?}").chars() {
                if c.is_ascii_uppercase() && !name.is_empty() {
                    name.push('_');
                }
                name.push(c.to_ascii_lowercase());
            }
            name
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn released_discriminants_and_order_are_preserved() {
        let sources = [
            Source::EtOpen,
            Source::SnortCommunity,
            Source::SigmaHq,
            Source::SigmaHqEmerging,
            Source::AgenticAttackDetections,
            Source::YaraForge,
        ];
        let models = [
            Model::EtSignature,
            Model::SnortSignature,
            Model::EtPolicySignature,
            Model::SigmaSignature,
            Model::AgenticAttackSignature,
            Model::YaraSignature,
        ];
        for (index, source) in sources.iter().enumerate() {
            assert_eq!(*source as usize, index);
        }
        for (index, model) in models.iter().enumerate() {
            assert_eq!(*model as usize, index);
        }
        assert!(sources.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(models.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn names_round_trip() {
        for s in [
            Source::YaraForge,
            Source::EtOpen,
            Source::SigmaHq,
            Source::SigmaHqEmerging,
        ] {
            assert_eq!(s.as_str().parse::<Source>().unwrap(), s);
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.as_str())
            );
        }
        for m in [
            Model::YaraSignature,
            Model::EtSignature,
            Model::EtPolicySignature,
            Model::SigmaSignature,
        ] {
            assert_eq!(m.as_str().parse::<Model>().unwrap(), m);
            assert_eq!(
                serde_json::to_string(&m).unwrap(),
                format!("\"{}\"", m.as_str())
            );
        }
        for o in [Os::Windows, Os::Linux, Os::Macos] {
            assert_eq!(o.as_str().parse::<Os>().unwrap(), o);
        }
        assert!("ET_OPEN".parse::<Source>().is_err());
        assert!("bsd".parse::<Os>().is_err());
    }

    #[test]
    fn pairs() {
        assert!(Model::YaraSignature.pairs_with(Source::YaraForge));
        assert!(!Model::SigmaSignature.pairs_with(Source::YaraForge));
        assert!(!Model::YaraSignature.pairs_with(Source::EtOpen));
        assert!(Model::EtSignature.pairs_with(Source::EtOpen));
        assert!(Model::EtPolicySignature.pairs_with(Source::EtOpen));
        assert!(!Model::EtSignature.pairs_with(Source::SigmaHq));
        assert!(Model::SigmaSignature.pairs_with(Source::SigmaHq));
        assert!(Model::SigmaSignature.pairs_with(Source::SigmaHqEmerging));
        assert!(!Model::SigmaSignature.pairs_with(Source::EtOpen));
    }
}
