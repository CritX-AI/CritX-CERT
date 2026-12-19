use super::CertError;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Already resolved operator policy overrides; no artifact can supply these.
#[derive(Debug, Default)]
pub struct RuntimeOptions<'a> {
    pub parameters: &'a [String],
}
#[derive(Debug, Serialize)]
pub struct RuntimeConfiguration {
    pub config_sha256: Option<String>,
    pub parameters_sha256: String,
    pub parameters: BTreeMap<String, Value>,
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: this boundary reports a fixed failure category; provider messages are not part of the record."
)]
pub(super) fn resolve(
    defaults: Option<&Value>,
    options: &RuntimeOptions<'_>,
) -> Result<RuntimeConfiguration, CertError> {
    let invalid = || CertError::InvalidConfiguration {
        detail: "policy parameter undeclared, duplicated, wrong category or out of bounds",
    };
    let mut effective = BTreeMap::new();
    if let Some(defaults) = defaults {
        for (name, value) in defaults.as_object().ok_or_else(invalid)? {
            super::bounded_token(name).map_err(|()| invalid())?;
            super::ensure_value_bounds(value, 0).map_err(|()| invalid())?;
            effective.insert(name.clone(), value.clone());
        }
    }
    if options.parameters.len() > 256
        || options.parameters.iter().map(String::len).sum::<usize>() > 1024 * 1024
    {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for parameter in options.parameters {
        let (name, raw) = parameter.split_once('=').ok_or_else(invalid)?;
        if !seen.insert(name) {
            return Err(invalid());
        }
        let value = super::parse_strict_json(raw.as_bytes()).map_err(|()| invalid())?;
        let old = effective.get(name).ok_or_else(invalid)?;
        if std::mem::discriminant(old) != std::mem::discriminant(&value) {
            return Err(invalid());
        }
        effective.insert(name.into(), value);
    }
    let bytes = serde_json::to_vec(&effective).map_err(|_| invalid())?;
    Ok(RuntimeConfiguration {
        config_sha256: None,
        parameters_sha256: super::sha256_text(&bytes),
        parameters: effective,
    })
}
