//! `ken check-sql --sql <SQL> [--catalog <CATALOG_JSON>]` subcommand.
//!
//! Parses raw SQL text into `data-query-ir/v1` and, when a catalog JSON file
//! is supplied, runs static semantic typechecking (`E042`, unit, currency,
//! quantity-kind, and temporal-role checks) before any history I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use ken_canon::canonicalize_value_jcs;
use ken_compiler::{
    ERR_NON_ADDITIVE_SUM, FieldMeta, MeasureLaw, RelationMeta, TemporalRole, TypeCheckError,
    parse_sql_to_ir, query_ir_digest_hex, typecheck_query_ir,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CatalogFile {
    relations: BTreeMap<String, RelationInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RelationInput {
    grain: Vec<String>,
    fields: BTreeMap<String, FieldInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FieldInput {
    quantity_kind: String,
    unit: String,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    temporal_role: Option<TemporalRoleInput>,
    law: MeasureLawInput,
    #[serde(default)]
    additive_across: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TemporalRoleInput {
    EventTime,
    ObservationTime,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MeasureLawInput {
    Sum,
    NonAdditive,
    Ratio,
}

pub(crate) fn run_check_sql(args: &[String]) -> Result<String, (&'static str, String)> {
    let (sql, catalog_path) = parse_args(args)?;
    let ir = parse_sql_to_ir(&sql).map_err(|e| ("SQL_PARSE_ERROR", e.to_string()))?;
    let query_ir_digest = query_ir_digest_hex(&ir).map_err(|e| ("IR_ERROR", e.to_string()))?;

    if let Some(path) = catalog_path {
        let catalog = load_catalog(&path)?;
        if let Err(err) = typecheck_query_ir(&ir, &catalog) {
            let code = match err {
                TypeCheckError::NonAdditiveSum { .. } => ERR_NON_ADDITIVE_SUM,
                _ => "TYPECHECK_ERROR",
            };
            return Err((code, err.to_string()));
        }
    }

    let ir_json = serde_json::to_value(&ir).map_err(|e| ("IR_ERROR", e.to_string()))?;
    let payload = json!({
        "status": "ok",
        "queryIrDigest": query_ir_digest,
        "ir": ir_json,
    });
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))
}

fn parse_args(args: &[String]) -> Result<(String, Option<String>), (&'static str, String)> {
    let mut sql = None;
    let mut catalog = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--sql" => sql = Some(val.clone()),
            "--catalog" => catalog = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }
    let sql = sql.ok_or_else(|| ("USAGE", "missing required --sql".to_owned()))?;
    Ok((sql, catalog))
}

fn load_catalog(path: &str) -> Result<BTreeMap<String, RelationMeta>, (&'static str, String)> {
    let raw = fs::read_to_string(path).map_err(|e| ("IO_ERROR", format!("{path}: {e}")))?;
    let file: CatalogFile =
        serde_json::from_str(&raw).map_err(|e| ("INVALID_CATALOG", format!("{path}: {e}")))?;

    let mut out = BTreeMap::new();
    for (rel_name, rel) in file.relations {
        let mut fields = BTreeMap::new();
        for (field_id, f) in rel.fields {
            let temporal_role = f.temporal_role.map(|r| match r {
                TemporalRoleInput::EventTime => TemporalRole::EventTime,
                TemporalRoleInput::ObservationTime => TemporalRole::ObservationTime,
            });
            let law = match f.law {
                MeasureLawInput::Sum => MeasureLaw::Sum,
                MeasureLawInput::NonAdditive => MeasureLaw::NonAdditive,
                MeasureLawInput::Ratio => MeasureLaw::Ratio,
            };
            fields.insert(
                field_id.clone(),
                FieldMeta {
                    field_id,
                    quantity_kind: f.quantity_kind,
                    unit: f.unit,
                    currency: f.currency,
                    temporal_role,
                    law,
                    additive_across: f.additive_across,
                },
            );
        }
        out.insert(
            rel_name.clone(),
            RelationMeta {
                name: rel_name,
                grain: rel.grain,
                fields,
            },
        );
    }
    Ok(out)
}
