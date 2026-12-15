//! Offline comparison of the vault's normalized substring matching.
//! This crate is outside the private-data-vault workspace and its wheels.

use aho_corasick::{AhoCorasick, AhoCorasickKind, BuildError};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    pybacked::PyBackedBytes,
    types::{PyBytes, PyTuple},
};

const MAX_PATTERNS: usize = 60_000;
const MAX_PATTERN_BYTES: usize = 8 * 1024 * 1024;
const MAX_FORMS: usize = 3;

fn invalid() -> PyErr {
    PyValueError::new_err("vault_export_value_pilot_invalid")
}

fn build_index<P: AsRef<[u8]>>(patterns: &[P]) -> Result<AhoCorasick, BuildError> {
    AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(patterns)
}

#[pyclass(frozen, module = "_vault_export_value_pilot")]
struct ValueMatcher {
    index: Option<AhoCorasick>,
}

#[pymethods]
impl ValueMatcher {
    #[staticmethod]
    fn admit(py: Python<'_>, patterns: &Bound<'_, PyTuple>) -> PyResult<Option<Self>> {
        if patterns.len() > MAX_PATTERNS {
            return Ok(None);
        }
        let mut bounded = Vec::new();
        bounded
            .try_reserve_exact(patterns.len())
            .map_err(|_| invalid())?;
        let mut remaining = MAX_PATTERN_BYTES;
        for pattern in patterns.iter() {
            let pattern = pattern.cast_into::<PyBytes>().map_err(|_| invalid())?;
            let bytes = PyBackedBytes::from(pattern);
            let Some(budget) = remaining.checked_sub(bytes.len()) else {
                return Ok(None);
            };
            remaining = budget;
            if !bytes.is_empty() {
                bounded.push(bytes);
            }
        }
        let index = if bounded.is_empty() {
            None
        } else {
            Some(py.detach(|| build_index(&bounded)).map_err(|_| invalid())?)
        };
        Ok(Some(Self { index }))
    }

    fn matches(&self, forms: &Bound<'_, PyTuple>) -> PyResult<bool> {
        if forms.len() > MAX_FORMS {
            return Err(invalid());
        }
        for form in forms.iter() {
            let form = form.cast_into::<PyBytes>().map_err(|_| invalid())?;
            if self
                .index
                .as_ref()
                .is_some_and(|index| index.is_match(form.as_bytes()))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn __repr__(&self) -> &'static str {
        "ValueMatcher(<redacted>)"
    }
}

#[pymodule(gil_used = true)]
fn _vault_export_value_pilot(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<ValueMatcher>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_matcher_handles_overlapping_and_non_ascii_patterns() {
        let index = build_index(&[b"hers".as_slice(), b"she", "été".as_bytes()]).unwrap();
        assert!(index.is_match(b"ushers"));
        assert!(index.is_match("un été"));
        assert!(!index.is_match("heritage"));
    }
}
