//! `ken why <result>` subcommand inspecting observations, corrections, tombstones/retractions,
//! exclusions, and derivation lineage (`P4`, `W01`, `E23`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use ken_canon::canonicalize_value_jcs;
use ken_exec::{DerivationReceipt, Row, verify_derivation_receipt};
use ken_history::{AssertionId, ResolutionDisposition, ResolutionEvidence};
use ken_numeric::{ExactBudget, ExactTracker};
use ken_workbench::{LineageInspectionView, REDACTED_EVIDENCE, inspect_lineage};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};

use crate::{RowInput, decode_rows, load_json};

/// Serialized result inspection input accepted by `ken why <result>`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WhyFile {
    receipt: DerivationReceipt,
    rows: Vec<RowInput>,
    #[serde(default)]
    evidence: Vec<EvidenceInput>,
    #[serde(default)]
    exclusions: Vec<ExclusionInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssertionIdInput {
    run: String,
    seq: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EvidenceInput {
    fact_id: String,
    disposition: String,
    #[serde(default)]
    winner: Option<AssertionIdInput>,
    #[serde(default)]
    winning_evidence_sha256: Option<String>,
    #[serde(default)]
    considered: Vec<AssertionIdInput>,
    #[serde(default)]
    retracted: Vec<AssertionIdInput>,
    #[serde(default)]
    evidence_refs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExclusionInput {
    subject: String,
    reason: String,
    #[serde(default)]
    evidence_ref: Option<String>,
}

/// Parsed CLI options for `ken why`.
struct WhyArgs {
    result_path: String,
    scopes: Vec<String>,
    has_scope_flag: bool,
    json_output: bool,
    refuse_unauthorized: bool,
}

struct EvaluatedEvidence {
    resolution: ResolutionEvidence,
    observations: Vec<AssertionId>,
    superseded: Vec<AssertionId>,
    evidence_refs: Vec<String>,
    authorized: bool,
}

struct EvaluatedExclusion {
    subject: String,
    reason: String,
    evidence_ref: Option<String>,
    authorized: bool,
}

/// Executes the `ken why` subcommand and returns either human-readable or JCS JSON output.
pub(crate) fn run_why(args: &[String]) -> Result<String, (&'static str, String)> {
    let opts = parse_why_args(args)?;
    let input: WhyFile = load_json(&opts.result_path)?;

    let tracker = ExactTracker::new(ExactBudget::default());
    let rows = decode_rows(&input.rows, &tracker)?;

    verify_derivation_receipt(&input.receipt, &rows)
        .map_err(|e| ("RECEIPT_MISMATCH", e.to_string()))?;

    let authorized = build_authorized_set(&opts, &input.receipt);

    let lineage = inspect_rows(
        &input.receipt.cut_digest,
        &rows,
        &authorized,
        opts.refuse_unauthorized,
    )?;
    let evidence = evaluate_evidence(&input.evidence, &authorized, opts.refuse_unauthorized)?;
    let exclusions = evaluate_exclusions(&input.exclusions, &authorized, opts.refuse_unauthorized)?;

    let all_authorized = lineage.iter().all(|v| v.all_authorized)
        && evidence.iter().all(|e| e.authorized)
        && exclusions.iter().all(|e| e.authorized);

    if opts.json_output {
        render_json(
            &input.receipt,
            &lineage,
            &evidence,
            &exclusions,
            all_authorized,
        )
    } else {
        Ok(render_human(
            &input.receipt,
            &lineage,
            &evidence,
            &exclusions,
            all_authorized,
        ))
    }
}

fn parse_why_args(args: &[String]) -> Result<WhyArgs, (&'static str, String)> {
    let mut result_path: Option<String> = None;
    let mut scopes: Vec<String> = Vec::new();
    let mut has_scope_flag = false;
    let mut json_output = false;
    let mut refuse_unauthorized = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| ("USAGE", "missing value for flag --scope".to_owned()))?;
                has_scope_flag = true;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        scopes.push(trimmed.to_owned());
                    }
                }
                i += 2;
            }
            "--json" => {
                json_output = true;
                i += 1;
            }
            "--refuse-unauthorized" => {
                refuse_unauthorized = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(("USAGE", format!("unknown flag {other:?}")));
            }
            positional => {
                if result_path.is_some() {
                    return Err((
                        "USAGE",
                        format!("unexpected extra positional argument {positional:?}"),
                    ));
                }
                result_path = Some(positional.to_owned());
                i += 1;
            }
        }
    }

    let result_path = result_path.ok_or_else(|| {
        (
            "USAGE",
            "usage: ken why <RESULT> [--scope <SCOPE>]... [--json] [--refuse-unauthorized]"
                .to_owned(),
        )
    })?;

    Ok(WhyArgs {
        result_path,
        scopes,
        has_scope_flag,
        json_output,
        refuse_unauthorized,
    })
}

fn build_authorized_set(opts: &WhyArgs, receipt: &DerivationReceipt) -> BTreeSet<String> {
    if opts.has_scope_flag {
        opts.scopes.iter().cloned().collect()
    } else {
        receipt
            .lineage_refs
            .iter()
            .chain(receipt.authorized_scope.iter())
            .cloned()
            .collect()
    }
}

fn inspect_rows(
    cut_digest: &str,
    rows: &[Row],
    authorized: &BTreeSet<String>,
    refuse_unauthorized: bool,
) -> Result<Vec<LineageInspectionView>, (&'static str, String)> {
    let mut views = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let view = inspect_lineage(cut_digest, idx, row, authorized, refuse_unauthorized)
            .map_err(|e| ("UNAUTHORIZED_LINEAGE", format!("E23: {e}")))?;
        views.push(view);
    }
    Ok(views)
}

fn parse_disposition(raw: &str) -> Result<ResolutionDisposition, (&'static str, String)> {
    match raw.to_ascii_lowercase().as_str() {
        "asserted" => Ok(ResolutionDisposition::Asserted),
        "tombstoned" => Ok(ResolutionDisposition::Tombstoned),
        "empty" => Ok(ResolutionDisposition::Empty),
        other => Err((
            "INVALID_EVIDENCE",
            format!("unsupported resolution disposition {other:?}"),
        )),
    }
}

fn to_assertion_id(input: &AssertionIdInput) -> AssertionId {
    AssertionId::new(input.run.clone(), input.seq)
}

fn evaluate_evidence(
    inputs: &[EvidenceInput],
    authorized: &BTreeSet<String>,
    refuse_unauthorized: bool,
) -> Result<Vec<EvaluatedEvidence>, (&'static str, String)> {
    let mut out = Vec::with_capacity(inputs.len());
    for item in inputs {
        let disposition = parse_disposition(&item.disposition)?;
        let winner = item.winner.as_ref().map(to_assertion_id);
        let considered: Vec<AssertionId> = item.considered.iter().map(to_assertion_id).collect();
        let retracted: Vec<AssertionId> = item.retracted.iter().map(to_assertion_id).collect();

        let mut all_ok = true;
        let mut filtered_refs = Vec::with_capacity(item.evidence_refs.len());
        for ev in &item.evidence_refs {
            if authorized.contains(ev) {
                filtered_refs.push(ev.clone());
            } else {
                all_ok = false;
                if refuse_unauthorized {
                    return Err((
                        "UNAUTHORIZED_LINEAGE",
                        "E23: lineage access denied: unauthorized evidence reference in resolution evidence"
                            .to_owned(),
                    ));
                }
                filtered_refs.push(REDACTED_EVIDENCE.to_owned());
            }
        }

        let superseded = match (&winner, considered.len()) {
            (Some(w), n) if n > 1 => considered.iter().filter(|a| *a != w).cloned().collect(),
            _ => Vec::new(),
        };

        let resolution = ResolutionEvidence {
            fact_id: item.fact_id.clone(),
            disposition,
            winner,
            winning_evidence_sha256: if all_ok {
                item.winning_evidence_sha256.clone()
            } else {
                item.winning_evidence_sha256
                    .as_ref()
                    .map(|_| REDACTED_EVIDENCE.to_owned())
            },
            considered: considered.clone(),
            retracted,
        };

        out.push(EvaluatedEvidence {
            resolution,
            observations: considered,
            superseded,
            evidence_refs: filtered_refs,
            authorized: all_ok,
        });
    }
    Ok(out)
}

fn evaluate_exclusions(
    inputs: &[ExclusionInput],
    authorized: &BTreeSet<String>,
    refuse_unauthorized: bool,
) -> Result<Vec<EvaluatedExclusion>, (&'static str, String)> {
    let mut out = Vec::with_capacity(inputs.len());
    for item in inputs {
        let (evidence_ref, ok) = match &item.evidence_ref {
            Some(ev) if authorized.contains(ev) => (Some(ev.clone()), true),
            Some(_) => {
                if refuse_unauthorized {
                    return Err((
                        "UNAUTHORIZED_LINEAGE",
                        "E23: lineage access denied: unauthorized evidence reference in exclusion"
                            .to_owned(),
                    ));
                }
                (Some(REDACTED_EVIDENCE.to_owned()), false)
            }
            None => (None, true),
        };
        out.push(EvaluatedExclusion {
            subject: item.subject.clone(),
            reason: item.reason.clone(),
            evidence_ref,
            authorized: ok,
        });
    }
    Ok(out)
}

fn fmt_assertion_id(id: &AssertionId) -> String {
    format!("{}:{}", id.run, id.seq)
}

fn fmt_disposition(d: ResolutionDisposition) -> &'static str {
    match d {
        ResolutionDisposition::Asserted => "asserted",
        ResolutionDisposition::Tombstoned => "tombstoned",
        ResolutionDisposition::Empty => "empty",
    }
}

fn render_json(
    receipt: &DerivationReceipt,
    lineage: &[LineageInspectionView],
    evidence: &[EvaluatedEvidence],
    exclusions: &[EvaluatedExclusion],
    all_authorized: bool,
) -> Result<String, (&'static str, String)> {
    let payload: JsonValue = json!({
        "version": "ken.why/v1",
        "receiptVerified": true,
        "derivationDigest": receipt.derivation_digest,
        "resultDigest": receipt.result_digest,
        "cutDigest": receipt.cut_digest,
        "catalogDigest": receipt.catalog_digest,
        "queryIrDigest": receipt.query_ir_digest,
        "numericProfileId": receipt.numeric_profile_id,
        "executionProfile": receipt.execution_profile,
        "rowCount": receipt.row_count,
        "allAuthorized": all_authorized,
        "observations": evidence.iter().map(|e| json!({
            "factId": e.resolution.fact_id,
            "disposition": fmt_disposition(e.resolution.disposition),
            "winner": e.resolution.winner.as_ref().map(fmt_assertion_id),
            "winningEvidenceSha256": e.resolution.winning_evidence_sha256,
            "considered": e.observations.iter().map(fmt_assertion_id).collect::<Vec<_>>(),
            "superseded": e.superseded.iter().map(fmt_assertion_id).collect::<Vec<_>>(),
            "retracted": e.resolution.retracted.iter().map(fmt_assertion_id).collect::<Vec<_>>(),
            "evidenceRefs": e.evidence_refs,
            "authorized": e.authorized,
        })).collect::<Vec<_>>(),
        "exclusions": exclusions.iter().map(|x| json!({
            "subject": x.subject,
            "reason": x.reason,
            "evidenceRef": x.evidence_ref,
            "authorized": x.authorized,
        })).collect::<Vec<_>>(),
        "lineage": lineage.iter().map(|v| json!({
            "rowIndex": v.row_index,
            "cutDigest": v.cut_digest,
            "allAuthorized": v.all_authorized,
            "links": v.links.iter().map(|l| json!({
                "evidenceRef": l.evidence_ref,
                "authorized": l.authorized,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    });

    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))
}

fn render_human(
    receipt: &DerivationReceipt,
    lineage: &[LineageInspectionView],
    evidence: &[EvaluatedEvidence],
    exclusions: &[EvaluatedExclusion],
    all_authorized: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "KEN WHY — Derivation Receipt Verified");
    let _ = writeln!(out, "  derivation: {}", receipt.derivation_digest);
    let _ = writeln!(out, "  result:     {}", receipt.result_digest);
    let _ = writeln!(out, "  cut:        {}", receipt.cut_digest);
    let _ = writeln!(out, "  catalog:    {}", receipt.catalog_digest);
    let _ = writeln!(out, "  query IR:   {}", receipt.query_ir_digest);
    let _ = writeln!(
        out,
        "  profiles:   {} / {}",
        receipt.numeric_profile_id, receipt.execution_profile
    );
    let _ = writeln!(out, "  rows:       {}", receipt.row_count);
    let _ = writeln!(
        out,
        "  authorized: {}",
        if all_authorized {
            "all"
        } else {
            "partial (some evidence redacted; E23)"
        }
    );

    let _ = writeln!(out, "\nObservations & Corrections ({}):", evidence.len());
    if evidence.is_empty() {
        let _ = writeln!(out, "  (none recorded)");
    } else {
        for e in evidence {
            let winner_str = e
                .resolution
                .winner
                .as_ref()
                .map_or_else(|| "none".to_owned(), fmt_assertion_id);
            let _ = writeln!(
                out,
                "  fact {} [{}] winner={winner_str}",
                e.resolution.fact_id,
                fmt_disposition(e.resolution.disposition),
            );
            if !e.superseded.is_empty() {
                let sup = e
                    .superseded
                    .iter()
                    .map(fmt_assertion_id)
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "    corrections (superseded): {sup}");
            }
            if !e.resolution.retracted.is_empty() {
                let ret = e
                    .resolution
                    .retracted
                    .iter()
                    .map(fmt_assertion_id)
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "    retracted: {ret}");
            }
            if !e.evidence_refs.is_empty() {
                let _ = writeln!(out, "    evidence: {}", e.evidence_refs.join(", "));
            }
        }
    }

    let _ = writeln!(out, "\nExclusions ({}):", exclusions.len());
    if exclusions.is_empty() {
        let _ = writeln!(out, "  (none recorded)");
    } else {
        for x in exclusions {
            let ev_suffix = x
                .evidence_ref
                .as_deref()
                .map_or_else(String::new, |ev| format!(" [evidence={ev}]"));
            let _ = writeln!(out, "  - {}: {}{ev_suffix}", x.subject, x.reason);
        }
    }

    let _ = writeln!(out, "\nLineage ({} rows):", lineage.len());
    for v in lineage {
        let refs = if v.links.is_empty() {
            "(none)".to_owned()
        } else {
            v.links
                .iter()
                .map(|l| l.evidence_ref.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "  row {}: {refs}", v.row_index);
    }

    out.trim_end().to_owned()
}
