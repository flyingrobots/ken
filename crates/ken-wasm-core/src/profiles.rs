//! Explicit numeric profile registry matching the native `ken-numeric` registry (`PR06`, `T07`).
//!
//! Ensures the WebAssembly execution path exposes the exact same ratified profile
//! identifiers (`bunny.exact/v1`, `ken.binary64.finite/v1`) and canonical digests
//! as native KEN, and fails closed on any unrecognized profile or digest mismatch.

use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};
use serde::{Deserialize, Serialize};

use crate::protocol::{WasmAdapterError, WasmErrorCode};

/// Canonical descriptor of one ratified numeric profile exported across the WASM boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NumericProfileEntry {
    /// Stable profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub id: String,
    /// Canonical `ken.numeric-profile/v1` SHA-256 hex digest.
    pub digest: String,
    /// Semantic profile kind (`exact` or `ieee754-binary64-finite`).
    pub kind: String,
}

/// Returns all ratified numeric profiles in deterministic canonical ID order,
/// derived directly from `ken_numeric::profile_digest_hex`.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if canonical digesting fails.
pub fn supported_numeric_profiles() -> Result<Vec<NumericProfileEntry>, WasmAdapterError> {
    let exact_digest = profile_digest_hex(NumericProfile::ExactV1).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to compute exact profile digest: {e}"),
        )
    })?;
    let bin64_digest = profile_digest_hex(NumericProfile::Binary64FiniteV1).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to compute binary64 profile digest: {e}"),
        )
    })?;
    Ok(vec![
        NumericProfileEntry {
            id: EXACT_PROFILE_ID.to_owned(),
            digest: exact_digest,
            kind: "exact".to_owned(),
        },
        NumericProfileEntry {
            id: KEN_BINARY64_PROFILE_ID.to_owned(),
            digest: bin64_digest,
            kind: "ieee754-binary64-finite".to_owned(),
        },
    ])
}

/// Resolves a profile identifier strictly against the native `ken-numeric` registry.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] with [`WasmErrorCode::UnsupportedNumericProfile`]
/// when `id` is not one of the two ratified v1 profiles.
pub fn resolve_numeric_profile(id: &str) -> Result<(NumericProfile, String), WasmAdapterError> {
    let profile = match id {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => {
            return Err(WasmAdapterError::new(
                WasmErrorCode::UnsupportedNumericProfile,
                format!(
                    "unsupported numeric profile {other:?}; expected {EXACT_PROFILE_ID:?} or {KEN_BINARY64_PROFILE_ID:?}"
                ),
            ));
        }
    };
    let digest = profile_digest_hex(profile).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to compute numeric profile digest: {e}"),
        )
    })?;
    Ok((profile, digest))
}

/// Resolves `id` and, when `expected_digest` is provided, verifies that it matches the
/// canonical `ken.numeric-profile/v1` digest.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] with [`WasmErrorCode::UnsupportedNumericProfile`] on
/// an unrecognized ID or [`WasmErrorCode::NumericProfileMismatch`] on digest mismatch.
pub fn verify_numeric_profile_binding(
    id: &str,
    expected_digest: Option<&str>,
) -> Result<(NumericProfile, String), WasmAdapterError> {
    let (profile, digest) = resolve_numeric_profile(id)?;
    if let Some(expected) = expected_digest
        && expected != digest
    {
        return Err(WasmAdapterError::new(
            WasmErrorCode::NumericProfileMismatch,
            format!(
                "numeric profile digest mismatch for {id:?}: expected {digest}, found {expected}"
            ),
        ));
    }
    Ok((profile, digest))
}
