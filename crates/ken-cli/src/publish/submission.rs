//! File-backed `ken publish submit` execution and restricted privileged audit log
//! persistence (`RFC 12` §6, `DC08`, `U13`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use ken_bundle::publisher::{
    AdapterInterface, AnalysisLimits, AtomicFileDeliverySink, AuditEntryMeta, CandidateQuerySpec,
    CatalogPairBinding, CommitCandidateInput, DisclosureClassifier, DisclosureContext,
    HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome, HistoryWatermarkCheck,
    ManagedPublicResponse, ManagedPublicationGate, OverlapResolution, PrivilegedAuditLog,
    PrivilegedAuditReason, PrivilegedAuditRecord, QueryAccessState, RedactedPublicLog,
    ReleaseAuthRequest, ReleaseCoverageBinding, ReleaseMode, RendererApproval, SessionExportState,
    StagedCandidateInput, StagedCarrierKind, StagingLimits, StagingOutcome, StagingRequest,
    StagingTarget, SubmitterSecret, resolve_history_snapshot, stage_publication,
};
use ken_bundle::{
    BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierProfile,
    HtmlShellSpec, PortableBundleV2, export_bundle_v2,
};
use ken_canon::{canonicalize_value_jcs, decode_strict_json};
use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
use ken_compiler::{
    DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
    QueryNode, RelationRef, SemanticType,
};
use ken_numeric::EXACT_PROFILE_ID;
use serde::Deserialize;
use serde_json::json;

use crate::verify::io::read_regular_file_bounded;

use super::adapter::{CANONICAL_BLOCKED_JSON, CliManagedPublishRequest, ManagedCliPublisher};
use super::config::{
    MANAGED_PUBLISH_REQUEST_VERSION, ManagedPublishCliConfig, ManagedPublishCliError,
    ManagedPublishLimits, map_verify_io_err,
};

/// Outcome of executing a file-backed `ken publish submit` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSubmissionOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Redacted public operational log entry.
    pub public_log: RedactedPublicLog,
    /// Canonical JCS JSON written to stdout.
    pub stdout_json: String,
    /// `true` iff approved and delivered.
    pub success: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WirePublishRequest {
    version: String,
    request_id: String,
    submitter_id: String,
    #[serde(default)]
    submitter_credential: Option<String>,
    artifact_name: String,
    session_export_authorized: bool,
    policy_id: String,
    policy_revision: u64,
    principal: String,
    audience: String,
    purpose: String,
    destination: String,
    operation: String,
    provider_namespace: String,
    scope: String,
    mode: ReleaseMode,
    requested_fields: BTreeSet<String>,
    #[serde(default)]
    requested_relationships: BTreeSet<String>,
    #[serde(default)]
    requested_transformations: BTreeSet<String>,
    output_shape: String,
    template: String,
    #[serde(default)]
    distribution_conditions: BTreeSet<String>,
    evaluated_at_epoch_secs: i64,
    #[serde(default)]
    overlap_resolution: Option<OverlapResolution>,
    #[serde(default)]
    history_availability: Option<HistoryAvailability>,
    #[serde(default)]
    active_review_triggers: BTreeSet<String>,
    base_catalog_path: String,
    companion_catalog_path: String,
    declared_composition_domain: String,
    carrier_kind: StagedCarrierKind,
    bundle_label: String,
    #[serde(default)]
    bundle_note: Option<String>,
    #[serde(default)]
    protected_markers: BTreeSet<String>,
}

/// Executes a file-backed `ken publish submit` request through [`ManagedCliPublisher`]
/// and [`AtomicFileDeliverySink`].
///
/// Enforces opt-in gate enablement, publisher-only submitter authentication, and
/// restricted-aggregate explicit approval BEFORE reading catalogs or opening the store
/// so unauthenticated callers cannot probe private policy state (`RFC 12` §6, `DC08`).
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] only on unsafe CLI paths (`O_NOFOLLOW`, symlink, FIFO,
/// byte ceiling, existing output target) or malformed CLI wire JSON. All policy, disclosure,
/// auth, and staging refusals return `Ok(CliSubmissionOutcome { success: false, .. })` with
/// uniform `RELEASE_BLOCKED`.
pub fn run_cli_submission_from_path(
    config: &ManagedPublishCliConfig,
    request_path: &Path,
    output_path: &Path,
    credential_override: Option<&SubmitterSecret>,
    audit_log_path: Option<&Path>,
    limits: ManagedPublishLimits,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    validate_output_path_safe(output_path)?;
    audit_log_path
        .map(validate_audit_log_path_safe)
        .transpose()?;
    let wire = load_wire_request(request_path, limits)?;

    let audit_secret = config
        .audit_access_secret
        .clone()
        .unwrap_or_else(|| SubmitterSecret::new("internal-audit-sealed"));
    let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
    let presented_secret = credential_override.cloned().unwrap_or_else(|| {
        SubmitterSecret::new(wire.submitter_credential.clone().unwrap_or_default())
    });

    if let Some(early_reason) = preflight_cli_submission(config, &wire, &presented_secret) {
        return finalize_blocked_submission(
            &mut audit_log,
            audit_log_path,
            &audit_secret,
            &wire,
            early_reason,
        );
    }

    let publisher = ManagedCliPublisher::from_config(config)?;
    let Some(gate) = publisher.gate() else {
        return finalize_blocked_submission(
            &mut audit_log,
            audit_log_path,
            &audit_secret,
            &wire,
            PrivilegedAuditReason::ManagedPublishingDisabled,
        );
    };

    let catalog_pair = load_catalog_pair_bounded(&wire, limits)?;
    let auth_request = build_auth_request_from_wire(&wire, &catalog_pair)?;
    let history_request = build_history_request_from_wire(&wire);
    let query_spec = build_query_spec_from_wire(&wire);
    let staging_outcome = stage_cli_candidate(
        gate,
        &catalog_pair,
        &auth_request,
        &history_request,
        &query_spec,
        &wire,
    );
    let staged_input = match &staging_outcome {
        Some(StagingOutcome::Staged(c)) => StagedCandidateInput::Staged(c),
        Some(blocked @ StagingOutcome::Blocked { .. }) => StagedCandidateInput::Blocked(blocked),
        None => StagedCandidateInput::NotReached,
    };

    let queries = [query_spec];
    let empty_labels = BTreeMap::new();
    let candidate = build_commit_candidate(
        &wire,
        &auth_request,
        &catalog_pair,
        &queries,
        &empty_labels,
        &history_request,
        staged_input,
    );

    let mut audit_file = audit_log_path
        .map(open_privileged_audit_file_for_append)
        .transpose()?;

    let session_export = auth_request.session_export;
    let mut sink = AtomicFileDeliverySink::new(&wire.destination, output_path);
    let outcome = publisher.publish(
        &CliManagedPublishRequest {
            submitter_id: wire.submitter_id,
            submitter_credential: &presented_secret,
            session_export,
            candidate,
        },
        &mut sink,
        &mut audit_log,
    );

    if let Some(file) = audit_file.as_mut() {
        persist_audit_log_to_file(&audit_log, &audit_secret, file)?;
    }
    Ok(CliSubmissionOutcome {
        success: outcome.exit_code == 0,
        public_response: outcome.public_response,
        public_log: outcome.public_log,
        stdout_json: outcome.stdout_json,
    })
}

/// Appends privileged audit records to a restricted (`0o600`, non-symlink) JSONL audit file.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unsafe path or I/O failure.
pub fn append_privileged_audit_records_path(
    path: &Path,
    records: &[PrivilegedAuditRecord],
) -> Result<(), ManagedPublishCliError> {
    let mut file = open_privileged_audit_file_for_append(path)?;
    write_privileged_audit_records_to_file(&mut file, records)
}

fn open_privileged_audit_file_for_append(path: &Path) -> Result<File, ManagedPublishCliError> {
    if path.as_os_str().is_empty() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log path must not be empty",
        });
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log path must be a regular non-symlink file",
        });
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::verify::io::UNIX_O_NOFOLLOW | crate::verify::io::UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|_| ManagedPublishCliError::Io)?;
    let meta = file.metadata().map_err(|_| ManagedPublishCliError::Io)?;
    if !meta.is_file() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log descriptor must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(ManagedPublishCliError::UnsafePath {
                reason: "audit log file must not have group or world permissions",
            });
        }
    }
    Ok(file)
}

fn write_privileged_audit_records_to_file(
    file: &mut File,
    records: &[PrivilegedAuditRecord],
) -> Result<(), ManagedPublishCliError> {
    for rec in records {
        let val = serde_json::to_value(rec).map_err(|_| ManagedPublishCliError::Io)?;
        let line = canonicalize_value_jcs(&val).map_err(|_| ManagedPublishCliError::Io)?;
        file.write_all(&line)
            .map_err(|_| ManagedPublishCliError::Io)?;
        file.write_all(b"\n")
            .map_err(|_| ManagedPublishCliError::Io)?;
    }
    file.sync_all().map_err(|_| ManagedPublishCliError::Io)?;
    Ok(())
}

/// Reads privileged audit records from a restricted JSONL file after verifying separate
/// audit access authority.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unauthorized credential, unsafe path, or invalid JSON.
pub fn read_privileged_audit_records_path(
    config: &ManagedPublishCliConfig,
    audit_log_path: &Path,
    presented_audit_secret: &SubmitterSecret,
    limits: ManagedPublishLimits,
) -> Result<Vec<PrivilegedAuditRecord>, ManagedPublishCliError> {
    if !config
        .to_gate_config()
        .verify_audit_access(presented_audit_secret)
    {
        return Err(ManagedPublishCliError::Unauthorized);
    }
    let bytes = read_regular_file_bounded(
        audit_log_path,
        limits.max_audit_log_bytes,
        "privileged_audit_log_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ManagedPublishCliError::Io)?;
    let mut records = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: PrivilegedAuditRecord =
            serde_json::from_str(trimmed).map_err(|_| ManagedPublishCliError::Io)?;
        records.push(rec);
    }
    Ok(records)
}

fn validate_output_path_safe(output_path: &Path) -> Result<(), ManagedPublishCliError> {
    if output_path.as_os_str().is_empty() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "output path must not be empty",
        });
    }
    match fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(ManagedPublishCliError::UnsafePath {
                    reason: "output path must not be a symlink",
                })
            } else {
                Err(ManagedPublishCliError::UnsafePath {
                    reason: "output path already exists; refusing overwrite",
                })
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ManagedPublishCliError::Io),
    }
}

fn validate_audit_log_path_safe(path: &Path) -> Result<(), ManagedPublishCliError> {
    if path.as_os_str().is_empty() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log path must not be empty",
        });
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ManagedPublishCliError::UnsafePath {
                    reason: "audit log path must be a regular non-symlink file",
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(ManagedPublishCliError::UnsafePath {
                        reason: "audit log file must not have group or world permissions",
                    });
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                match fs::metadata(parent) {
                    Ok(parent_meta) if parent_meta.is_dir() => {}
                    Ok(_) => {
                        return Err(ManagedPublishCliError::UnsafePath {
                            reason: "audit log parent path must be a directory",
                        });
                    }
                    Err(parent_err) if parent_err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(ManagedPublishCliError::UnsafePath {
                            reason: "audit log parent directory does not exist",
                        });
                    }
                    Err(parent_err) if parent_err.kind() == std::io::ErrorKind::NotADirectory => {
                        return Err(ManagedPublishCliError::UnsafePath {
                            reason: "audit log parent path must be a directory",
                        });
                    }
                    Err(_) => return Err(ManagedPublishCliError::Io),
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
            Err(ManagedPublishCliError::UnsafePath {
                reason: "audit log parent path must be a directory",
            })
        }
        Err(_) => Err(ManagedPublishCliError::Io),
    }
}

fn preflight_cli_submission(
    config: &ManagedPublishCliConfig,
    wire: &WirePublishRequest,
    presented_secret: &SubmitterSecret,
) -> Option<PrivilegedAuditReason> {
    if !config.enabled {
        return Some(PrivilegedAuditReason::ManagedPublishingDisabled);
    }
    if !config
        .to_gate_config()
        .verify_submitter(&wire.submitter_id, presented_secret)
    {
        return Some(PrivilegedAuditReason::UnauthorizedSubmitter {
            submitter_id: wire.submitter_id.clone(),
        });
    }
    if !wire.session_export_authorized {
        return Some(PrivilegedAuditReason::SessionExportNotAuthorized {
            detail: "session export authorization required prior to managed publication".to_owned(),
        });
    }
    if wire.mode == ReleaseMode::RestrictedAggregate && !config.allow_restricted_aggregate {
        return Some(PrivilegedAuditReason::RestrictedAggregateNotApprovedByOperator);
    }
    None
}

fn load_wire_request(
    request_path: &Path,
    limits: ManagedPublishLimits,
) -> Result<WirePublishRequest, ManagedPublishCliError> {
    let raw_req_bytes = read_regular_file_bounded(
        request_path,
        limits.max_request_bytes,
        "publish_request_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let raw_req = std::str::from_utf8(&raw_req_bytes).map_err(|_| {
        ManagedPublishCliError::InvalidRequest {
            detail: "request file was not valid UTF-8".to_owned(),
        }
    })?;
    parse_wire_request(raw_req)
}

fn parse_wire_request(raw: &str) -> Result<WirePublishRequest, ManagedPublishCliError> {
    if raw.contains('\0') {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "request must not contain NUL bytes".to_owned(),
        });
    }
    let val =
        decode_strict_json(raw.as_bytes()).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "invalid strict JSON in publish request".to_owned(),
        })?;
    let wire: WirePublishRequest =
        serde_json::from_value(val).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "request did not match ken.managed-publish-request/v1 schema".to_owned(),
        })?;
    if wire.version != MANAGED_PUBLISH_REQUEST_VERSION {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: format!(
                "unsupported request version (expected {MANAGED_PUBLISH_REQUEST_VERSION})"
            ),
        });
    }
    if wire.requested_fields.is_empty() {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "requestedFields must contain at least one non-empty field name".to_owned(),
        });
    }
    if wire.requested_fields.iter().any(|f| f.trim().is_empty()) {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "requestedFields must not contain empty or whitespace-only field names"
                .to_owned(),
        });
    }
    Ok(wire)
}

fn load_catalog_pair_bounded(
    wire: &WirePublishRequest,
    limits: ManagedPublishLimits,
) -> Result<CheckedCatalogPair, ManagedPublishCliError> {
    let base_bytes = read_regular_file_bounded(
        Path::new(&wire.base_catalog_path),
        limits.max_catalog_bytes,
        "base_catalog_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let comp_bytes = read_regular_file_bounded(
        Path::new(&wire.companion_catalog_path),
        limits.max_catalog_bytes,
        "companion_catalog_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let base_str =
        std::str::from_utf8(&base_bytes).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "base catalog was not valid UTF-8".to_owned(),
        })?;
    let comp_str =
        std::str::from_utf8(&comp_bytes).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "companion catalog was not valid UTF-8".to_owned(),
        })?;
    load_checked_catalog_pair_json(base_str, comp_str).map_err(|_| {
        ManagedPublishCliError::InvalidRequest {
            detail: "base and companion catalog pair failed verification".to_owned(),
        }
    })
}

fn build_auth_request_from_wire(
    wire: &WirePublishRequest,
    catalog_pair: &CheckedCatalogPair,
) -> Result<ReleaseAuthRequest, ManagedPublishCliError> {
    let catalog_binding =
        CatalogPairBinding::new(catalog_pair.base_digest(), catalog_pair.companion_digest())
            .map_err(|_| ManagedPublishCliError::InvalidRequest {
                detail: "catalog pair binding failed".to_owned(),
            })?;
    let transformations = if wire.requested_transformations.is_empty() {
        BTreeSet::from(["identity".to_owned(), "rename".to_owned()])
    } else {
        wire.requested_transformations.clone()
    };
    let session_export = if wire.session_export_authorized {
        SessionExportState::Authorized
    } else {
        SessionExportState::Denied
    };
    Ok(ReleaseAuthRequest {
        policy_id: wire.policy_id.clone(),
        policy_revision: wire.policy_revision,
        principal: wire.principal.clone(),
        audience: wire.audience.clone(),
        purpose: wire.purpose.clone(),
        destination: wire.destination.clone(),
        operation: wire.operation.clone(),
        catalog_pair: catalog_binding,
        provider_namespace: wire.provider_namespace.clone(),
        scope: wire.scope.clone(),
        mode: wire.mode,
        requested_fields: wire.requested_fields.clone(),
        requested_relationships: wire.requested_relationships.clone(),
        requested_transformations: transformations,
        output_shape: wire.output_shape.clone(),
        template: wire.template.clone(),
        distribution_conditions: wire.distribution_conditions.clone(),
        evaluated_at_epoch_secs: wire.evaluated_at_epoch_secs,
        query_access: QueryAccessState::Established,
        session_export,
        overlap_resolution: wire
            .overlap_resolution
            .unwrap_or(OverlapResolution::Resolved),
        history_availability: wire
            .history_availability
            .unwrap_or(HistoryAvailability::Available),
        active_review_triggers: wire.active_review_triggers.clone(),
    })
}

fn build_history_request_from_wire(wire: &WirePublishRequest) -> HistoryQueryRequest {
    HistoryQueryRequest {
        target_audience: wire.audience.clone(),
        policy_id: wire.policy_id.clone(),
        policy_revision: wire.policy_revision,
        candidate_composition_domain: wire.declared_composition_domain.clone(),
        candidate_artifact_name: wire.artifact_name.clone(),
        limits: AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        },
        watermark_check: HistoryWatermarkCheck::LedgerOnly,
    }
}

fn build_query_spec_from_wire(wire: &WirePublishRequest) -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: format!("cli.{}", wire.request_id),
        query: QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Project {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        name: wire.scope.clone(),
                        layer: Layer::Silver,
                        schema_digest: None,
                    },
                }),
                fields: wire
                    .requested_fields
                    .iter()
                    .map(|field| ProjectedField {
                        alias: field.clone(),
                        expr: Expr::Field {
                            field_id: field.clone(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    })
                    .collect(),
            },
        },
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    }
}

fn build_commit_candidate<'a>(
    wire: &WirePublishRequest,
    auth_request: &'a ReleaseAuthRequest,
    catalog_pair: &'a CheckedCatalogPair,
    queries: &'a [CandidateQuerySpec],
    empty_labels: &'a BTreeMap<String, String>,
    history_request: &'a HistoryQueryRequest,
    staged_input: StagedCandidateInput<'a>,
) -> CommitCandidateInput<'a> {
    CommitCandidateInput {
        request_id: wire.request_id.clone(),
        package_id: None,
        artifact_name: wire.artifact_name.clone(),
        auth_request,
        catalog_pair,
        candidate_queries: queries,
        auxiliary_associations: &[],
        trusted_association_labels: empty_labels,
        coverage: ReleaseCoverageBinding {
            query_access: QueryAccessState::Established,
            coverage_decision_digest: Some("e".repeat(64)),
            footprint_digest: Some("f".repeat(64)),
            operation_kind: Some("aggregate_query".to_owned()),
        },
        source_cut_digests: BTreeSet::from(["d".repeat(64)]),
        parent_artifact_digest: None,
        scenario_digest: None,
        overlay_digest: None,
        branch_receipt_digest: None,
        staged_projection: None,
        history_request,
        staged_candidate: staged_input,
        restricted_composition: None,
        cross_policy_comparison: None,
        non_restricted_witness: None,
        recorded_at_epoch_secs: wire.evaluated_at_epoch_secs,
    }
}

fn build_cli_bundle(label: &str, note: Option<&str>) -> Option<PortableBundleV2> {
    let query_json = canonicalize_value_jcs(&json!({
        "label": label,
    }))
    .ok()?;
    let pinned_json = canonicalize_value_jcs(&json!({
        "pinned": label,
    }))
    .ok()?;
    let result_json = canonicalize_value_jcs(&json!({
        "label": label,
        "ward": "W-01",
        "note": note.unwrap_or("approved-public-summary"),
    }))
    .ok()?;
    let entries = vec![
        BundleEntryInputV2::Embedded {
            path: "query/public.json".to_owned(),
            role: BundleRoleV2::Query,
            bytes: query_json,
        },
        BundleEntryInputV2::Embedded {
            path: "catalog/base.json".to_owned(),
            role: BundleRoleV2::BaseCatalog,
            bytes: b"{\"format\":\"wesley-data-catalog/v2\"}".to_vec(),
        },
        BundleEntryInputV2::Embedded {
            path: "catalog/evidence.json".to_owned(),
            role: BundleRoleV2::EvidenceCatalog,
            bytes: b"{\"format\":\"ken.evidence-catalog/v1\"}".to_vec(),
        },
        BundleEntryInputV2::Embedded {
            path: "profiles/numeric.json".to_owned(),
            role: BundleRoleV2::NumericProfile,
            bytes: b"{\"numericProfile\":\"bunny.exact/v1\"}".to_vec(),
        },
        BundleEntryInputV2::Embedded {
            path: "profiles/execution.json".to_owned(),
            role: BundleRoleV2::ExecutionProfile,
            bytes: b"{\"executionProfile\":\"ken.exec/v1\"}".to_vec(),
        },
        BundleEntryInputV2::Embedded {
            path: "coverage/manifest.json".to_owned(),
            role: BundleRoleV2::CoverageManifest,
            bytes: b"{\"coverage\":\"established\"}".to_vec(),
        },
        BundleEntryInputV2::Embedded {
            path: "inputs/pinned.json".to_owned(),
            role: BundleRoleV2::PinnedInput,
            bytes: pinned_json,
        },
        BundleEntryInputV2::Embedded {
            path: "expected/result.json".to_owned(),
            role: BundleRoleV2::ExpectedResult,
            bytes: result_json,
        },
        BundleEntryInputV2::Embedded {
            path: "expected/lineage.json".to_owned(),
            role: BundleRoleV2::ExpectedLineage,
            bytes: b"{\"lineage\":[]}".to_vec(),
        },
    ];
    export_bundle_v2(
        BundleKindV2::Baseline,
        None,
        entries,
        BundleLimitsV2::default(),
    )
    .ok()
}

fn stage_cli_candidate(
    gate: &ManagedPublicationGate,
    catalog_pair: &CheckedCatalogPair,
    auth_request: &ReleaseAuthRequest,
    history_request: &HistoryQueryRequest,
    query_spec: &CandidateQuerySpec,
    wire: &WirePublishRequest,
) -> Option<StagingOutcome> {
    let snap = gate.worker().store().read_snapshot().ok()?;
    let authorizer = snap.authorizer();
    let policy = snap
        .policy_registry()
        .resolve(&wire.policy_id, wire.policy_revision)?;
    let prior_releases = match resolve_history_snapshot(
        snap.overlap_index(),
        snap.ledger(),
        history_request,
    )
    .ok()?
    {
        HistoryResolutionOutcome::Resolved(hist) => hist.prior_release_summaries(),
        HistoryResolutionOutcome::Blocked { .. } => Vec::new(),
    };
    let context = DisclosureContext {
        prior_releases,
        auxiliary_associations: Vec::new(),
        trusted_association_labels: BTreeMap::new(),
    };
    let disclosure = DisclosureClassifier::new()
        .evaluate(
            catalog_pair,
            &authorizer,
            auth_request,
            query_spec,
            &context,
        )
        .ok()?;
    if disclosure.verdict().blocks_release() {
        return None;
    }
    let bundle = build_cli_bundle(&wire.bundle_label, wire.bundle_note.as_deref())?;
    let (target, renderer) = build_staging_target_and_renderer(wire)?;
    stage_publication(&StagingRequest {
        policy,
        disclosure_decision: &disclosure,
        staged_projection: None,
        bundle: &bundle,
        renderer: &renderer,
        target: &target,
        protected_markers: wire.protected_markers.clone(),
        limits: StagingLimits::default(),
    })
    .ok()
}

fn build_staging_target_and_renderer(
    wire: &WirePublishRequest,
) -> Option<(StagingTarget, RendererApproval)> {
    match wire.carrier_kind {
        StagedCarrierKind::KenBinaryV2 => Some((
            StagingTarget::KenBinaryV2,
            RendererApproval {
                template_id: wire.template.clone(),
                output_shape: wire.output_shape.clone(),
                carrier_kind: StagedCarrierKind::KenBinaryV2,
                approved_shell_version: None,
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            },
        )),
        StagedCarrierKind::HtmlInertV1 => Some((
            StagingTarget::HtmlInertV1 {
                profile: HtmlCarrierProfile::V1,
                shell: HtmlShellSpec {
                    title: format!("KEN Managed Report {}", wire.bundle_label),
                    shell_version: "ken.shell-inert/v1".to_owned(),
                    static_summary: wire
                        .bundle_note
                        .clone()
                        .unwrap_or_else(|| "Approved managed summary".to_owned()),
                },
            },
            RendererApproval {
                template_id: wire.template.clone(),
                output_shape: wire.output_shape.clone(),
                carrier_kind: StagedCarrierKind::HtmlInertV1,
                approved_shell_version: Some("ken.shell-inert/v1".to_owned()),
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            },
        )),
        StagedCarrierKind::HtmlOfflineReaderV1 => None,
    }
}

fn persist_audit_log_to_file(
    audit_log: &PrivilegedAuditLog,
    audit_secret: &SubmitterSecret,
    file: &mut File,
) -> Result<(), ManagedPublishCliError> {
    let records = audit_log
        .read_authorized(audit_secret)
        .map_err(|_| ManagedPublishCliError::Unauthorized)?;
    write_privileged_audit_records_to_file(file, records)
}

fn persist_audit_log_if_configured(
    audit_log: &PrivilegedAuditLog,
    audit_secret: &SubmitterSecret,
    audit_log_path: Option<&Path>,
) -> Result<(), ManagedPublishCliError> {
    if let Some(log_path) = audit_log_path {
        let mut file = open_privileged_audit_file_for_append(log_path)?;
        persist_audit_log_to_file(audit_log, audit_secret, &mut file)?;
    }
    Ok(())
}

fn finalize_blocked_submission(
    audit_log: &mut PrivilegedAuditLog,
    audit_log_path: Option<&Path>,
    audit_secret: &SubmitterSecret,
    wire: &WirePublishRequest,
    reason: PrivilegedAuditReason,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    audit_log.record_entry(
        AuditEntryMeta {
            recorded_at_epoch_secs: wire.evaluated_at_epoch_secs,
            interface: AdapterInterface::Cli,
            submitter_id: &wire.submitter_id,
            request_id: &wire.request_id,
            destination: &wire.destination,
        },
        false,
        reason,
    );
    persist_audit_log_if_configured(audit_log, audit_secret, audit_log_path)?;
    Ok(CliSubmissionOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(AdapterInterface::Cli),
        stdout_json: CANONICAL_BLOCKED_JSON.to_owned(),
        success: false,
    })
}
