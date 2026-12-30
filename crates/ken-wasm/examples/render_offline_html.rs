//! Opt-in development target that renders ONLY the pinned synthetic PR06 fixture
//! (`fixtures/replay/pr06_offline_html_cases.json`) into a self-contained offline
//! executable HTML investigation (`T08`, `RFC 13 §5`, `PR06`).
//!
//! Usage:
//! ```bash
//! ./tools/wasm/build-wasm.sh
//! cargo run -p ken-wasm --example render_offline_html -- /tmp/ken-pr06-offline.html
//! ```

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use ken_bundle::{
    BundleLimitsV2, HTML_OFFLINE_READER_SHELL_VERSION, HtmlCarrierProfile, OfflineReaderLimits,
    OfflineReaderShellSpec, decode_carrier_v2, write_offline_html_reader_v2_to_path,
};
use ken_canon::domain_digest_hex;
use ken_compiler::evidence::TypedFieldRef;
use ken_compiler::{
    AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, GroupKey,
    Layer, Measure, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType,
    SortDirection, SortKey, query_ir_digest_hex,
};
use ken_exec::{
    BranchCutProvider, BranchRelationSchema, ExecContext, ExecutionMetadata,
    canonical_result_digest_hex, decode_silver_rows, emit_derivation_receipt, execute_with_budget,
};
use ken_history::{
    CaptureInput, CutFileSource, capture_manifest, resolve_verified_cut, serialize_manifest_jcs,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
    profile_digest_hex,
};
use ken_wasm::{
    BaselineCarrierInputs, CarrierExecutionProfileDoc, CarrierNumericProfileDoc,
    CarrierResolutionProfileDoc, WasmLimits, build_baseline_investigation_carrier_v2_base64,
    verify_zero_host_imports,
};
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, UnixNanos};
use serde::Deserialize;
use serde_json::json;

const PR08_FIXTURE_JSON: &str =
    include_str!("../../../fixtures/replay/pr06_offline_html_cases.json");
const RESOLVER_VERSION: &str = "ken.resolver/v1";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureFile {
    logical_name: String,
    source: CutFileSource,
    lines: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BaselineTotalsFixture {
    title: String,
    static_summary: String,
    namespace: String,
    relation: String,
    files: Vec<FixtureFile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OfflineHtmlCasesFixture {
    baseline_grouped_totals: BaselineTotalsFixture,
}

fn build_grouped_sum_ir(relation: &str, profile: NumericProfile) -> QueryIr {
    let grouped = QueryNode::Group {
        input: Box::new(QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        }),
        keys: vec![GroupKey {
            alias: "group".to_owned(),
            expr: Expr::Field {
                field_id: "group".to_owned(),
                semantic_type: SemanticType::String,
            },
        }],
        measures: vec![Measure {
            alias: "total".to_owned(),
            op: AggregateOp::Sum,
            expr: Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        }],
    };
    let projected = QueryNode::Project {
        input: Box::new(grouped),
        fields: vec![
            ProjectedField {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            },
            ProjectedField {
                alias: "total".to_owned(),
                expr: Expr::AggregateRef {
                    alias: "total".to_owned(),
                    agg: AggregateOp::Sum,
                    semantic_type: SemanticType::ExactInt,
                },
                semantic_type: SemanticType::ExactInt,
            },
        ],
    };
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        numeric_profile: profile.id().to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Sort {
            input: Box::new(projected),
            keys: vec![SortKey {
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        },
    }
}

struct CanonicalCatalogPair {
    base_json: Vec<u8>,
    evidence_json: Vec<u8>,
    base_digest: String,
    branch_schema: BranchRelationSchema,
}

fn build_canonical_catalog_pair(relation: &str) -> Result<CanonicalCatalogPair, String> {
    let base_catalog_val = json!({
        "format": "wesley-data-catalog/v2",
        "semanticProfile": "ken.semantic/v1",
        "numericProfiles": [EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID],
        "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
        "relations": [
            {
                "name": relation,
                "layer": "silver",
                "grain": ["group"],
                "fields": [
                    {
                        "id": "group",
                        "physicalType": "String",
                        "semanticType": {
                            "quantityKind": "GroupId",
                            "unit": "dimension",
                            "currency": null,
                            "temporalRole": null,
                            "law": "NON_ADDITIVE",
                            "additiveAcross": [],
                            "zeroDenominator": null
                        }
                    },
                    {
                        "id": "value",
                        "physicalType": "Int64",
                        "semanticType": {
                            "quantityKind": "MetricValue",
                            "unit": "count",
                            "currency": null,
                            "temporalRole": null,
                            "law": "SUM",
                            "additiveAcross": ["group"],
                            "zeroDenominator": null
                        }
                    }
                ]
            }
        ]
    });
    let base_digest = domain_digest_hex("wesley-data-catalog/v2", &base_catalog_val)
        .map_err(|e| e.to_string())?;
    let evidence_catalog_val = json!({
        "format": "ken.evidence-catalog/v1",
        "baseCatalogDigest": base_digest,
        "relations": {
            relation: {
                "privacyUnit": null,
                "fields": {
                    "group": { "nullable": false, "domain": null, "roles": ["public"] },
                    "value": { "nullable": false, "domain": null, "roles": ["public"] }
                }
            }
        },
        "relationships": {}
    });
    let branch_schema = BranchRelationSchema {
        relation: relation.to_owned(),
        fact_id_field: None,
        fields: vec![
            TypedFieldRef {
                field_id: "group".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("dimension".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ],
    };
    Ok(CanonicalCatalogPair {
        base_json: serde_json::to_vec(&base_catalog_val).map_err(|e| e.to_string())?,
        evidence_json: serde_json::to_vec(&evidence_catalog_val).map_err(|e| e.to_string())?,
        base_digest,
        branch_schema,
    })
}

struct MountedCaseCut {
    mem_fs: MemoryFilesystem,
    capture_inputs: Vec<CaptureInput>,
    cut_files: BTreeMap<String, Vec<u8>>,
}

fn mount_case_cut_files(case: &BaselineTotalsFixture) -> Result<MountedCaseCut, String> {
    let mut mem_fs = MemoryFilesystem::new(UnixNanos::new(0));
    let mut capture_inputs = Vec::new();
    let mut cut_files = BTreeMap::new();
    for file in &case.files {
        let content = format!("{}\n", file.lines.join("\n"));
        let full_path = format!("/cut/{}", file.logical_name);
        if let Some((parent, _)) = full_path.rsplit_once('/') {
            mem_fs
                .create_dir_all(parent, Access::Default)
                .map_err(|e| e.to_string())?;
        }
        mem_fs
            .create_new(&full_path, content.as_bytes(), Access::Default)
            .map_err(|e| e.to_string())?;
        capture_inputs.push(CaptureInput {
            logical_name: file.logical_name.clone(),
            path: full_path,
            source: file.source,
        });
        cut_files.insert(file.logical_name.clone(), content.into_bytes());
    }
    Ok(MountedCaseCut {
        mem_fs,
        capture_inputs,
        cut_files,
    })
}

fn build_synthetic_bundle(
    case: &BaselineTotalsFixture,
) -> Result<ken_bundle::PortableBundleV2, String> {
    let MountedCaseCut {
        mem_fs,
        capture_inputs,
        cut_files,
    } = mount_case_cut_files(case)?;
    let cut_manifest =
        capture_manifest(&mem_fs, &case.namespace, &capture_inputs).map_err(|e| e.to_string())?;
    let resolved =
        resolve_verified_cut(&mem_fs, "/cut", &cut_manifest).map_err(|e| e.to_string())?;
    let profile = NumericProfile::ExactV1;
    let ir = build_grouped_sum_ir(&case.relation, profile);
    let ir_digest = query_ir_digest_hex(&ir).map_err(|e| e.to_string())?;
    let catalog_pair = build_canonical_catalog_pair(&case.relation)?;

    let ctx = ExecContext::with_scopes([case.relation.clone()]);
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let silver_rows = decode_silver_rows(
        &resolved.rows,
        &catalog_pair.branch_schema,
        &mut tracker,
        &ctx,
    )
    .map_err(|e| e.to_string())?;
    let plan = AdmittedPlan {
        query_ir_digest: ir_digest,
        cut_digest: resolved.cut_id.clone(),
        catalog_digest: catalog_pair.base_digest,
        obligations: Vec::new(),
    };
    let provider = BranchCutProvider::for_baseline(&resolved.cut_id, &case.relation, silver_rows);
    let output_rows = execute_with_budget(&plan, &ir, &provider, &ctx, ExactBudget::default())
        .map_err(|e| e.to_string())?;
    let result_digest = canonical_result_digest_hex(&output_rows).map_err(|e| e.to_string())?;
    let lineage_refs: Vec<String> = output_rows
        .iter()
        .flat_map(|r| r.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let baseline_receipt = emit_derivation_receipt(
        &plan,
        &ir,
        &ctx,
        &output_rows,
        ExecutionMetadata {
            invocation_id: "ken-wasm-deterministic".to_owned(),
            physical_plan_id: "ken-wasm-in-memory".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    )
    .map_err(|e| e.to_string())?;

    let profile_digest = profile_digest_hex(profile).map_err(|e| e.to_string())?;
    let coverage_manifest = json!({
        "format": "ken.coverage-manifest/v1",
        "namespace": case.namespace,
        "cutDigest": resolved.cut_id,
        "segments": [],
    });
    let inputs = BaselineCarrierInputs {
        query_ir_json: serde_json::to_vec(&ir).map_err(|e| e.to_string())?,
        base_catalog_json: catalog_pair.base_json,
        evidence_catalog_json: catalog_pair.evidence_json,
        numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
            profile: profile.id().to_owned(),
            digest: Some(profile_digest),
        })
        .map_err(|e| e.to_string())?,
        execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
            profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        })
        .map_err(|e| e.to_string())?,
        resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
            resolver_version: RESOLVER_VERSION.to_owned(),
        })
        .map_err(|e| e.to_string())?,
        coverage_manifest_json: serde_json::to_vec(&coverage_manifest)
            .map_err(|e| e.to_string())?,
        cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
            .map_err(|e| e.to_string())?
            .into_bytes(),
        cut_files,
        expected_result_json: serde_json::to_vec(&json!({
            "resultDigest": result_digest,
            "derivationDigest": baseline_receipt.derivation_digest,
        }))
        .map_err(|e| e.to_string())?,
        expected_lineage_json: serde_json::to_vec(&json!({ "lineageRefs": lineage_refs }))
            .map_err(|e| e.to_string())?,
    };

    let (_artifact, carrier_bytes, _b64) =
        build_baseline_investigation_carrier_v2_base64(inputs, &WasmLimits::default())
            .map_err(|e| e.to_string())?;
    decode_carrier_v2(&carrier_bytes, BundleLimitsV2::default()).map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let Some(out_arg) = args.get(1) else {
        return Err("usage: render_offline_html <output-html-path> [wasm-binary-path]".to_owned());
    };
    let out_path = PathBuf::from(out_arg);
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| "unable to resolve repository root".to_owned())?
        .to_path_buf();
    let wasm_path = args.get(2).map_or_else(
        || repo_root.join("target/wasm32-unknown-unknown/release/ken_wasm.wasm"),
        PathBuf::from,
    );

    let wasm_bytes = fs::read(&wasm_path).map_err(|e| {
        format!(
            "failed to read compiled wasm at {}: {e}",
            wasm_path.display()
        )
    })?;
    verify_zero_host_imports(&wasm_bytes)
        .map_err(|e| format!("compiled wasm failed zero-import audit: {e}"))?;

    let fixture: OfflineHtmlCasesFixture =
        serde_json::from_str(PR08_FIXTURE_JSON).map_err(|e| e.to_string())?;
    let case = &fixture.baseline_grouped_totals;
    let bundle = build_synthetic_bundle(case)?;

    let doc = write_offline_html_reader_v2_to_path(
        &bundle,
        HtmlCarrierProfile::V1,
        &OfflineReaderShellSpec {
            title: case.title.clone(),
            shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
            static_summary: case.static_summary.clone(),
            auto_replay: true,
        },
        &wasm_bytes,
        &out_path,
        OfflineReaderLimits::default(),
    )
    .map_err(|e| e.to_string())?;

    let summary = json!({
        "outputPath": out_path.display().to_string(),
        "htmlBytes": doc.html_bytes.len(),
        "artifactDigest": doc.artifact_digest,
        "carrierSha256": doc.carrier_sha256,
        "shellDigest": doc.shell_digest,
        "distributionDigest": doc.distribution_digest,
        "wasmBuildSha256": doc.wasm_build_sha256,
        "cspPolicy": doc.csp_policy,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
