use std::collections::HashSet;

use sha2::{Digest, Sha256};

use super::{Indicator, IndicatorError, IndicatorMatcher, MAX_INDICATORS};

const MAGIC: &[u8] = b"RULECIOC1";
const DIGEST_BYTES: usize = 32;

/// An immutable normalized indicator set, readable only by its writing `rulec` version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndicatorBundle {
    indicators: Vec<Indicator>,
}

impl IndicatorBundle {
    pub(super) fn new(indicators: Vec<Indicator>) -> Self {
        Self { indicators }
    }

    /// Returns the normalized list indicators and selected source metadata.
    #[must_use]
    pub fn indicators(&self) -> &[Indicator] {
        &self.indicators
    }

    /// Builds prefix tables, a parent-domain lookup set and exact-match sets.
    #[must_use]
    pub fn matcher(&self) -> IndicatorMatcher<'_> {
        IndicatorMatcher::new(self)
    }

    /// Serializes this set with its writer version and a SHA-256 integrity digest.
    ///
    /// # Errors
    ///
    /// Returns an error if JSON serialization or the version-length conversion fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IndicatorError> {
        self.to_bytes_as(crate::VERSION)
    }

    fn to_bytes_as(&self, version: &str) -> Result<Vec<u8>, IndicatorError> {
        let length = u16::try_from(version.len()).map_err(|error| {
            IndicatorError::CorruptBundle(format!("encoding writer version: {error}"))
        })?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(version.as_bytes());
        serde_json::to_writer(&mut bytes, &self.indicators).map_err(|error| {
            IndicatorError::CorruptBundle(format!("serializing indicators: {error}"))
        })?;
        let digest = Sha256::digest(&bytes);
        bytes.extend_from_slice(&digest);
        Ok(bytes)
    }

    /// Reads an intact bundle produced by this exact version of `rulec`.
    ///
    /// # Errors
    ///
    /// Rejects other writer versions, truncation, altered bytes, trailing data,
    /// invalid JSON, duplicate keys and sets above the product indicator limit.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IndicatorError> {
        let invalid =
            || IndicatorError::CorruptBundle("invalid framing, payload or digest".to_owned());
        let body_len = bytes.len().checked_sub(DIGEST_BYTES).ok_or_else(invalid)?;
        let (body, checksum) = bytes.split_at(body_len);
        if Sha256::digest(body).as_slice() != checksum {
            return Err(invalid());
        }
        let rest = body.strip_prefix(MAGIC).ok_or_else(invalid)?;
        let length = u16::from_le_bytes([
            *rest.first().ok_or_else(invalid)?,
            *rest.get(1).ok_or_else(invalid)?,
        ]);
        let rest = rest.get(2..).ok_or_else(invalid)?;
        let version_end = usize::from(length);
        let version = std::str::from_utf8(rest.get(..version_end).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        if version != crate::VERSION {
            return Err(IndicatorError::VersionMismatch {
                bundle_version: version.to_owned(),
            });
        }
        let indicators: Vec<Indicator> =
            serde_json::from_slice(rest.get(version_end..).ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        if indicators.len() > MAX_INDICATORS {
            return Err(IndicatorError::IndicatorLimit);
        }
        let mut keys = HashSet::with_capacity(indicators.len());
        if indicators.iter().any(|indicator| {
            (indicator.value.is_empty() && indicator.kind != super::IndicatorKind::UserAgent)
                || !keys.insert((indicator.kind, &indicator.value))
        }) {
            return Err(invalid());
        }
        Ok(Self::new(indicators))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_version_and_every_damaged_byte_are_rejected() {
        let bundle = IndicatorBundle::new(Vec::new());
        assert!(matches!(
            IndicatorBundle::from_bytes(&bundle.to_bytes_as("another-release").unwrap()),
            Err(IndicatorError::VersionMismatch { .. })
        ));
        let bytes = bundle.to_bytes().unwrap();
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            *changed.get_mut(index).unwrap() ^= 1;
            assert!(IndicatorBundle::from_bytes(&changed).is_err());
            assert!(IndicatorBundle::from_bytes(bytes.get(..index).unwrap()).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(IndicatorBundle::from_bytes(&trailing).is_err());
    }
}
