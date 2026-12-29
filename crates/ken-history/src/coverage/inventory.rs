//! Authoritative source inventory pinning and cut-completeness verification (`F04`).
//!
//! This module owns [`AuthoritativeInventory`] (`ken.source-inventory/v1`), which
//! pins the exact required set of committed Parley-vous prefixes for a finite
//! namespace so that verifying a cut checks every authoritative file rather than
//! only the subset a manifest happens to list.

use std::collections::BTreeMap;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use parley_vous_core::port::Filesystem;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::coverage::error::CoverageError;
use crate::manifest::{
    CaptureInput, CutFileEntry, CutFileSource, CutManifest, CutManifestError, PARLEY_PROVIDER_KIND,
    capture_manifest, validate_logical_name, validate_manifest_integrity, validate_namespace,
    validate_sha256_hex,
};

/// Canonical format tag and digest domain for authoritative source inventories.
pub const AUTHORITATIVE_INVENTORY_DOMAIN: &str = "ken.source-inventory/v1";

/// Domain separator for binding an authoritative inventory digest to an authorization scope.
pub const INVENTORY_SCOPE_DOMAIN: &str = "ken.inventory-scope/v1";

/// One required committed file prefix in an [`AuthoritativeInventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryEntry {
    /// Normalized, relative logical name independent of physical mount root.
    pub logical_name: String,
    /// Required file source kind (`receipt` or `history`).
    pub source: CutFileSource,
    /// Required committed prefix length in bytes.
    pub byte_len: u64,
    /// Required number of complete `\n`-terminated lines in the committed prefix.
    pub line_count: u64,
    /// Required lowercase 64-hex SHA-256 digest of the committed prefix bytes.
    pub sha256: String,
}

impl From<&CutFileEntry> for InventoryEntry {
    fn from(entry: &CutFileEntry) -> Self {
        Self {
            logical_name: entry.logical_name.clone(),
            source: entry.source,
            byte_len: entry.byte_len,
            line_count: entry.line_count,
            sha256: entry.sha256.clone(),
        }
    }
}

/// Authoritative source inventory pinning the complete required file set and
/// committed prefix boundaries for a finite Parley-vous namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeInventory {
    /// Format tag; must equal [`AUTHORITATIVE_INVENTORY_DOMAIN`].
    pub format: String,
    /// Provider kind tag; must equal [`PARLEY_PROVIDER_KIND`].
    pub provider_kind: String,
    /// Logical finite namespace covered by this inventory.
    pub namespace: String,
    /// Identifier of the authority that pinned this source inventory.
    pub authority_id: String,
    /// Required committed file prefixes, strictly sorted by `logical_name`.
    pub entries: Vec<InventoryEntry>,
    /// Lowercase 64-hex SHA-256 digest over `AUTHORITATIVE_INVENTORY_DOMAIN || 0x00 || JCS(payload)`.
    pub digest: String,
}

/// Captures and pins an [`AuthoritativeInventory`] from the complete set of files
/// defining a finite Parley-vous namespace on `fs`.
///
/// # Errors
///
/// Returns [`CoverageError`] if `authority_id` or `namespace` is invalid, any file
/// cannot be captured cleanly as a `\n`-terminated committed prefix, or digesting fails.
pub fn pin_authoritative_inventory(
    fs: &impl Filesystem,
    namespace: &str,
    authority_id: &str,
    inputs: &[CaptureInput],
) -> Result<AuthoritativeInventory, CoverageError> {
    validate_authority_id(authority_id)?;
    let manifest = capture_manifest(fs, namespace, inputs)?;
    pin_authoritative_inventory_from_manifest(authority_id, &manifest)
}

/// Pins an [`AuthoritativeInventory`] directly from an authoritative [`CutManifest`].
///
/// Validates full manifest integrity before pinning.
///
/// # Errors
///
/// Returns [`CoverageError`] if `authority_id` is invalid or `manifest` fails integrity checks.
pub fn pin_authoritative_inventory_from_manifest(
    authority_id: &str,
    manifest: &CutManifest,
) -> Result<AuthoritativeInventory, CoverageError> {
    validate_authority_id(authority_id)?;
    validate_manifest_integrity(manifest)?;
    let entries: Vec<InventoryEntry> = manifest.entries.iter().map(InventoryEntry::from).collect();
    let digest = compute_inventory_digest(
        AUTHORITATIVE_INVENTORY_DOMAIN,
        &manifest.provider_kind,
        &manifest.namespace,
        authority_id,
        &entries,
    )?;
    Ok(AuthoritativeInventory {
        format: AUTHORITATIVE_INVENTORY_DOMAIN.to_owned(),
        provider_kind: manifest.provider_kind.clone(),
        namespace: manifest.namespace.clone(),
        authority_id: authority_id.to_owned(),
        entries,
        digest,
    })
}

/// Validates every structural and cryptographic invariant of an [`AuthoritativeInventory`].
///
/// # Errors
///
/// Returns [`CoverageError`] on unsupported format/provider, invalid identifiers,
/// duplicate or unsorted entries, malformed digests, or a digest mismatch.
pub fn validate_authoritative_inventory(
    inventory: &AuthoritativeInventory,
) -> Result<(), CoverageError> {
    if inventory.format != AUTHORITATIVE_INVENTORY_DOMAIN {
        return Err(CoverageError::UnsupportedInventoryFormat {
            found: inventory.format.clone(),
            expected: AUTHORITATIVE_INVENTORY_DOMAIN,
        });
    }
    if inventory.provider_kind != PARLEY_PROVIDER_KIND {
        return Err(CoverageError::UnsupportedInventoryProvider {
            found: inventory.provider_kind.clone(),
            expected: PARLEY_PROVIDER_KIND,
        });
    }
    validate_namespace(&inventory.namespace)?;
    validate_authority_id(&inventory.authority_id)?;
    validate_sha256_hex(None, &inventory.digest)?;

    let mut prev: Option<&str> = None;
    for entry in &inventory.entries {
        let _ = validate_logical_name(&entry.logical_name)?;
        validate_sha256_hex(Some(&entry.logical_name), &entry.sha256)?;
        if let Some(p) = prev {
            match p.cmp(&entry.logical_name) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => {
                    return Err(CoverageError::Manifest(
                        CutManifestError::DuplicateLogicalName {
                            name: entry.logical_name.clone(),
                        },
                    ));
                }
                std::cmp::Ordering::Greater => {
                    return Err(CoverageError::UnsortedInventoryEntries);
                }
            }
        }
        prev = Some(&entry.logical_name);
    }

    let expected = compute_inventory_digest(
        &inventory.format,
        &inventory.provider_kind,
        &inventory.namespace,
        &inventory.authority_id,
        &inventory.entries,
    )?;
    if inventory.digest != expected {
        return Err(CoverageError::InventoryDigestMismatch {
            expected: inventory.digest.clone(),
            actual: expected,
        });
    }
    Ok(())
}

/// Strictly decodes and validates an [`AuthoritativeInventory`] from JSON.
///
/// Rejects duplicate keys, unknown fields, unsafe untagged integers, and tampered digests.
///
/// # Errors
///
/// Returns [`CoverageError`] if strict JSON decoding, schema parsing, or validation fails.
pub fn parse_authoritative_inventory_json(
    json: &str,
) -> Result<AuthoritativeInventory, CoverageError> {
    let value = decode_strict_json(json.as_bytes())?;
    let inventory: AuthoritativeInventory =
        serde_json::from_value(value).map_err(|e| CoverageError::Serialize(e.to_string()))?;
    validate_authoritative_inventory(&inventory)?;
    Ok(inventory)
}

/// Serializes a validated [`AuthoritativeInventory`] to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`CoverageError`] if validation or canonicalization fails.
pub fn serialize_authoritative_inventory_jcs(
    inventory: &AuthoritativeInventory,
) -> Result<String, CoverageError> {
    validate_authoritative_inventory(inventory)?;
    let value =
        serde_json::to_value(inventory).map_err(|e| CoverageError::Serialize(e.to_string()))?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|e| CoverageError::Serialize(e.to_string()))
}

/// Verifies that `manifest` covers the exact finite namespace and committed prefixes
/// pinned by `inventory`, failing closed on omitted files, unexpected extra files,
/// partial prefixes, expanded prefixes, or content mismatches.
///
/// # Errors
///
/// Returns [`CoverageError`] on any inventory or manifest mismatch.
pub fn verify_cut_against_inventory(
    inventory: &AuthoritativeInventory,
    manifest: &CutManifest,
) -> Result<(), CoverageError> {
    validate_authoritative_inventory(inventory)?;
    validate_manifest_integrity(manifest)?;

    if manifest.namespace != inventory.namespace {
        return Err(CoverageError::NamespaceMismatch {
            expected: inventory.namespace.clone(),
            actual: manifest.namespace.clone(),
        });
    }

    let cut_map: BTreeMap<&str, &CutFileEntry> = manifest
        .entries
        .iter()
        .map(|e| (e.logical_name.as_str(), e))
        .collect();
    let inv_map: BTreeMap<&str, &InventoryEntry> = inventory
        .entries
        .iter()
        .map(|e| (e.logical_name.as_str(), e))
        .collect();

    for req in &inventory.entries {
        let Some(actual) = cut_map.get(req.logical_name.as_str()) else {
            return Err(CoverageError::OmittedInventoryEntry {
                logical_name: req.logical_name.clone(),
            });
        };
        verify_entry_matches(req, actual)?;
    }

    for actual in &manifest.entries {
        if !inv_map.contains_key(actual.logical_name.as_str()) {
            return Err(CoverageError::UnexpectedCutEntry {
                logical_name: actual.logical_name.clone(),
            });
        }
    }

    Ok(())
}

/// Computes the canonical `scopeDigest` binding an authoritative inventory digest
/// and an authorization/population scope identifier (`ken.inventory-scope/v1`).
///
/// # Errors
///
/// Returns [`CoverageError`] if `inventory_digest` is not 64 lowercase hex digits,
/// `authorization_scope` is empty or contains NUL, or framing fails.
pub fn compute_inventory_scope_digest(
    inventory_digest: &str,
    authorization_scope: &str,
) -> Result<String, CoverageError> {
    validate_sha256_hex(None, inventory_digest)?;
    if authorization_scope.trim().is_empty() || authorization_scope.as_bytes().contains(&0) {
        return Err(CoverageError::InvalidSegmentSpec {
            reason: "authorization_scope must be non-empty and free of NUL".to_owned(),
        });
    }
    let mut payload = Map::new();
    payload.insert(
        "authorizationScope".to_owned(),
        Value::String(authorization_scope.to_owned()),
    );
    payload.insert(
        "inventoryDigest".to_owned(),
        Value::String(inventory_digest.to_owned()),
    );
    Ok(domain_digest_hex(
        INVENTORY_SCOPE_DOMAIN,
        &Value::Object(payload),
    )?)
}

fn verify_entry_matches(req: &InventoryEntry, actual: &CutFileEntry) -> Result<(), CoverageError> {
    if actual.source != req.source {
        return Err(CoverageError::InventorySourceMismatch {
            logical_name: req.logical_name.clone(),
            expected: req.source,
            actual: actual.source,
        });
    }
    if actual.byte_len < req.byte_len {
        return Err(CoverageError::PartialPrefix {
            logical_name: req.logical_name.clone(),
            expected_bytes: req.byte_len,
            actual_bytes: actual.byte_len,
        });
    }
    if actual.byte_len > req.byte_len {
        return Err(CoverageError::PrefixBoundaryMismatch {
            logical_name: req.logical_name.clone(),
            expected_bytes: req.byte_len,
            actual_bytes: actual.byte_len,
        });
    }
    if actual.line_count != req.line_count {
        return Err(CoverageError::PrefixLineCountMismatch {
            logical_name: req.logical_name.clone(),
            expected_lines: req.line_count,
            actual_lines: actual.line_count,
        });
    }
    if actual.sha256 != req.sha256 {
        return Err(CoverageError::PrefixDigestMismatch {
            logical_name: req.logical_name.clone(),
            expected_sha256: req.sha256.clone(),
            actual_sha256: actual.sha256.clone(),
        });
    }
    Ok(())
}

fn validate_authority_id(authority_id: &str) -> Result<(), CoverageError> {
    if authority_id.trim().is_empty() || authority_id.as_bytes().contains(&0) {
        return Err(CoverageError::InvalidAuthorityId);
    }
    Ok(())
}

fn compute_inventory_digest(
    format: &str,
    provider_kind: &str,
    namespace: &str,
    authority_id: &str,
    entries: &[InventoryEntry],
) -> Result<String, CoverageError> {
    let entries_val =
        serde_json::to_value(entries).map_err(|e| CoverageError::Serialize(e.to_string()))?;
    let mut payload = Map::new();
    payload.insert(
        "authority_id".to_owned(),
        Value::String(authority_id.to_owned()),
    );
    payload.insert("entries".to_owned(), entries_val);
    payload.insert("format".to_owned(), Value::String(format.to_owned()));
    payload.insert("namespace".to_owned(), Value::String(namespace.to_owned()));
    payload.insert(
        "provider_kind".to_owned(),
        Value::String(provider_kind.to_owned()),
    );
    Ok(domain_digest_hex(
        AUTHORITATIVE_INVENTORY_DOMAIN,
        &Value::Object(payload),
    )?)
}
