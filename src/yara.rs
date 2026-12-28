//! YARA-Forge core bundles and byte-oriented scanning.
use std::{
    io::Read,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    time::Duration,
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};

use crate::{BundleError, VERSION};

pub(crate) const MAX_MATCHES: usize = 1_000; // Unmeasured starting limit.
const MAGIC: &[u8; 8] = b"YARACBDL";

/// Severity derived from a YARA-Forge score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum YaraSeverity {
    /// Score of at least 80.
    Major,
    /// Score from 65 through 79.
    Minor,
    /// Lower or absent score.
    Informational,
}

/// A retained rule and its complete source metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraRule {
    /// The rule name, used as its id.
    pub id: String,
    /// Description, or the id when absent.
    pub title: String,
    /// All authors joined with commas.
    pub author: String,
    /// Integer score in 0..=100, if present.
    pub score: Option<u8>,
    /// Severity derived from the score.
    pub severity: YaraSeverity,
    /// Reference metadata.
    pub reference: Option<String>,
    /// License URL.
    pub license_url: String,
    /// Whether the rule is a private dependency.
    pub private: bool,
    /// Complete original rule text.
    pub text: String,
}

/// Source rules for YARA-Forge, without compiled machine code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraBundle {
    pub(crate) imports: Vec<String>,
    pub(crate) rules: Arc<[YaraRule]>,
}

/// A sanitized YARA compilation failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum YaraCompileError {
    /// YARA-X rejected a rule; source diagnostics are deliberately omitted.
    #[error("YARA rule {id}: {code}")]
    Rule {
        /// Rule id.
        id: String,
        /// YARA-X error code.
        code: String,
    },
    /// The runtime could not create executable code.
    #[error("YARA executable runtime initialization failed")]
    RuntimeUnavailable,
}

pub(crate) fn compile_sources<'a>(
    imports: &[String],
    sources: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<yara_x::Rules, YaraCompileError> {
    catch_unwind(AssertUnwindSafe(|| {
        let mut compiler = yara_x::Compiler::new();
        compiler.enable_includes(false);
        for module in imports {
            compiler
                .add_source(format!("import \"{module}\"").as_str())
                .map_err(|e| YaraCompileError::Rule {
                    id: String::new(),
                    code: e.code().into(),
                })?;
        }
        for (id, source) in sources {
            compiler
                .add_source(source)
                .map_err(|e| YaraCompileError::Rule {
                    id: id.into(),
                    code: e.code().into(),
                })?;
        }
        Ok(compiler.build())
    }))
    .map_err(|_| YaraCompileError::RuntimeUnavailable)?
}

impl YaraBundle {
    /// Returns the retained rules, including private dependencies.
    #[must_use]
    pub fn rules(&self) -> &[YaraRule] {
        &self.rules
    }

    /// Serializes the bundle deterministically with this crate's version.
    ///
    /// # Errors
    /// Returns an error if serialization or compression fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, BundleError> {
        let length = u16::try_from(VERSION.len())
            .map_err(|_| BundleError::Serialize("version too long".into()))?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(VERSION.as_bytes());
        let mut encoder = GzEncoder::new(bytes, Compression::default());
        serde_json::to_writer(&mut encoder, self)
            .map_err(|_| BundleError::Serialize("YARA metadata".into()))?;
        encoder
            .finish()
            .map_err(|_| BundleError::Serialize("YARA compression".into()))
    }

    /// Reads a YARA bundle written by this version of the crate.
    ///
    /// # Errors
    /// Rejects other bundle types, versions, truncated or corrupt data.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        let rest = bytes.strip_prefix(MAGIC).ok_or_else(|| {
            if MAGIC.starts_with(bytes) {
                BundleError::Truncated
            } else {
                BundleError::NotABundle
            }
        })?;
        let header: [u8; 2] = rest
            .get(..2)
            .ok_or(BundleError::Truncated)?
            .try_into()
            .map_err(|_| BundleError::Truncated)?;
        let len = usize::from(u16::from_le_bytes(header));
        let version = rest.get(2..2 + len).ok_or(BundleError::Truncated)?;
        if version != VERSION.as_bytes() {
            return Err(BundleError::VersionMismatch {
                bundle_version: String::from_utf8_lossy(version).into_owned(),
                rulec_version: VERSION.into(),
            });
        }
        let mut json = Vec::new();
        GzDecoder::new(rest.get(2 + len..).ok_or(BundleError::Truncated)?)
            .read_to_end(&mut json)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::UnexpectedEof => BundleError::Truncated,
                _ => BundleError::Corrupt("YARA compression".into()),
            })?;
        serde_json::from_slice(&json).map_err(|_| BundleError::Corrupt("YARA metadata".into()))
    }

    /// Compiles all rules into a shared immutable program.
    ///
    /// # Errors
    /// Returns sanitized rule errors or runtime initialization failure.
    pub fn compile(&self) -> Result<CompiledYara, YaraCompileError> {
        let rules = compile_sources(
            &self.imports,
            self.rules.iter().map(|r| (r.id.as_str(), r.text.as_str())),
        )?;
        Ok(CompiledYara {
            metadata: Arc::clone(&self.rules),
            rules,
        })
    }
}

/// An immutable program that can be shared between scanning threads.
pub struct CompiledYara {
    metadata: Arc<[YaraRule]>,
    rules: yara_x::Rules,
}
/// A reusable scanner owned by one scanning thread.
pub struct YaraScanner<'a> {
    metadata: &'a [YaraRule],
    scanner: yara_x::Scanner<'a>,
}
/// A matching string's first occurrence; matched bytes are never returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YaraStringMatch<'a> {
    /// String identifier.
    pub name: &'a str,
    /// Byte offset of the first match.
    pub offset: usize,
    /// Byte length of that occurrence.
    pub length: usize,
}
/// A matching public rule with its metadata and matching public strings.
#[derive(Debug)]
pub struct YaraMatch<'a> {
    /// Retained rule metadata.
    pub rule: &'a YaraRule,
    /// First occurrence of every matching string.
    pub strings: Vec<YaraStringMatch<'a>>,
}
/// A sanitized scan failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum YaraScanError {
    /// The scan exceeded its deadline.
    #[error("YARA scan timed out")]
    Timeout,
    /// Scanning failed without exposing input bytes.
    #[error("YARA scan failed")]
    Failed,
}
impl CompiledYara {
    /// Creates an independent scanner for this thread.
    ///
    /// # Errors
    /// Returns runtime initialization failure if executable memory is unavailable.
    pub fn scanner(&self) -> Result<YaraScanner<'_>, YaraCompileError> {
        let mut scanner = catch_unwind(AssertUnwindSafe(|| yara_x::Scanner::new(&self.rules)))
            .map_err(|_| YaraCompileError::RuntimeUnavailable)?;
        scanner
            .max_matches_per_pattern(MAX_MATCHES)
            .console_log(|_| {});
        Ok(YaraScanner {
            metadata: &self.metadata,
            scanner,
        })
    }
}
impl<'a> YaraScanner<'a> {
    /// Scans bytes with a deadline and returns every matching public rule.
    ///
    /// YARA-X rounds deadlines up to whole seconds and may stop up to one
    /// second early. A scanner remains reusable after timeout.
    ///
    /// # Errors
    /// Returns a distinct timeout or a sanitized scan failure.
    pub fn scan(
        &mut self,
        bytes: &[u8],
        timeout: Duration,
    ) -> Result<Vec<YaraMatch<'a>>, YaraScanError> {
        self.scanner.set_timeout(timeout);
        let result = self.scanner.scan(bytes).map_err(|e| match e {
            yara_x::ScanError::Timeout => YaraScanError::Timeout,
            _ => YaraScanError::Failed,
        })?;
        Ok(result
            .matching_rules()
            .filter_map(|found| {
                let rule = self
                    .metadata
                    .iter()
                    .find(|r| r.id == found.identifier() && !r.private)?;
                let strings = found
                    .patterns()
                    .filter(|p| !p.is_private())
                    .filter_map(|p| {
                        let range = p.matches().next()?.range();
                        Some(YaraStringMatch {
                            name: p.identifier(),
                            offset: range.start,
                            length: range.len(),
                        })
                    })
                    .collect();
                Some(YaraMatch { rule, strings })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bundle(condition: &str) -> YaraBundle {
        YaraBundle {
            imports: vec![],
            rules: vec![YaraRule {
                id: "sample".into(),
                title: "sample".into(),
                author: "Example".into(),
                score: None,
                severity: YaraSeverity::Informational,
                reference: None,
                license_url: "L".into(),
                private: false,
                text: format!("rule sample {{ condition: {condition} }}"),
            }]
            .into(),
        }
    }
    #[test]
    fn timeout_then_reuse() {
        let bundle = bundle("for all i in (1..1000000000): (uint8(i % filesize) == 0)");
        let compiled = bundle.compile().unwrap();
        let mut scanner = compiled.scanner().unwrap();
        assert!(matches!(
            scanner.scan(&[0; 100], Duration::from_secs(1)),
            Err(YaraScanError::Timeout)
        ));
        assert!(
            scanner
                .scan(b"x", Duration::from_secs(5))
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn public_scanner_caps_pattern_matches() {
        for (condition, matches, expected_hits) in [("#a == 1000", 1000, 1), ("#a > 1000", 1001, 0)]
        {
            let mut b = bundle(condition);
            Arc::make_mut(&mut b.rules).first_mut().unwrap().text =
                format!(r#"rule sample {{ strings: $a="a" condition: {condition} }}"#);
            let compiled = b.compile().unwrap();
            let mut scanner = compiled.scanner().unwrap();
            assert_eq!(
                scanner
                    .scan(&vec![b'a'; matches], Duration::from_secs(5))
                    .unwrap()
                    .len(),
                expected_hits,
                "{matches} matches with {condition}"
            );
        }
    }
    #[test]
    fn private_strings_and_version() {
        let mut b = bundle("$a and $b");
        Arc::make_mut(&mut b.rules).first_mut().unwrap().text =
            r#"rule sample { strings: $a = "marker" private $b = "public" condition: $a and $b }"#
                .into();
        let compiled = b.compile().unwrap();
        let mut scanner = compiled.scanner().unwrap();
        let hits = scanner
            .scan(b"marker public", Duration::from_secs(5))
            .unwrap();
        assert_eq!(hits.first().unwrap().strings.len(), 1);
        assert_eq!(hits.first().unwrap().strings.first().unwrap().name, "$b");
        let mut bytes = b.to_bytes().unwrap();
        *bytes.get_mut(10).unwrap() = b'9';
        assert!(matches!(
            YaraBundle::from_bytes(&bytes),
            Err(BundleError::VersionMismatch { .. })
        ));
    }
    #[test]
    fn scans_non_utf8_bytes_and_returns_first_range() {
        let mut bundle = bundle("$a");
        Arc::make_mut(&mut bundle.rules).first_mut().unwrap().text =
            "rule sample { strings: $a={FF 00 41} condition: $a }".into();
        let compiled = bundle.compile().unwrap();
        let mut scanner = compiled.scanner().unwrap();
        let hits = scanner
            .scan(
                &[0xfe, b' ', 0xff, 0, b'A', 0xff, 0, b'A'],
                Duration::from_secs(5),
            )
            .unwrap();
        let found = hits.first().unwrap().strings.first().unwrap();
        assert_eq!(found.name, "$a");
        assert_eq!(found.offset, 2);
        assert_eq!(found.length, 3);
        assert!(
            scanner
                .scan(&[], Duration::from_secs(5))
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn program_owns_metadata_across_threads() {
        let bundle = bundle("filesize > 0");
        let compiled = Arc::new(bundle.compile().unwrap());
        drop(bundle);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let compiled = Arc::clone(&compiled);
            handles.push(std::thread::spawn(move || {
                let mut scanner = compiled.scanner().unwrap();
                assert_eq!(scanner.scan(b"x", Duration::from_secs(5)).unwrap().len(), 1);
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn executable_memory_denied() {
        const CHILD: &str = "RULEC_MDWE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let zero = libc::c_ulong::from(0_u8);
            // SAFETY: prctl changes only the isolated child's memory policy,
            // has no pointer arguments, and runs before YARA initialization.
            let result = unsafe {
                libc::prctl(
                    libc::PR_SET_MDWE,
                    libc::c_ulong::from(libc::PR_MDWE_REFUSE_EXEC_GAIN),
                    zero,
                    zero,
                    zero,
                )
            };
            assert_eq!(result, 0, "Linux kernel must support PR_SET_MDWE");
            assert!(matches!(
                bundle("true").compile(),
                Err(YaraCompileError::RuntimeUnavailable)
            ));
            use std::io::Write;
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file("core.yar", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"/* Name: core\nCreation Date: 2026-12-27 */\nrule sample { meta: author=\"A\" license_url=\"L\" condition: true }").unwrap();
            let zip = writer.finish().unwrap().into_inner();
            assert!(matches!(
                crate::convert_yara_forge(&zip, &crate::Blocklist::default()),
                Err(crate::YaraForgeError::RuntimeUnavailable)
            ));
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "yara::tests::executable_memory_denied",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    #[test]
    fn errors_hide_source() {
        let source = r#"rule example { strings: $a="sensitive_source_marker" condition: unknown }"#;
        let error = compile_sources(&[], [("example", source)]).err().unwrap();
        assert!(!format!("{error:?}").contains("sensitive_source_marker"));
        assert!(
            matches!(error,YaraCompileError::Rule {id,code} if id=="example" && !code.is_empty())
        );
    }
}
