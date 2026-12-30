//! Safe Rust byte adapter, in-memory replay runtime, and WebAssembly binary import auditor
//! for KEN (`T07`, `RFC 13 §5`, `PR06`).
//!
//! This crate is 100% `#![forbid(unsafe_code)]` and panic-free. It wires:
//! - Explicit native numeric profile registry (`bunny.exact/v1`, `ken.binary64.finite/v1`).
//! - Strict tagged wire value encoding (`ken.int/v1`, `ken.rational/v1`, finite `binary64`)
//!   preserving exact integers above `2^53` and reduced rationals across host boundaries.
//! - Bounded `.ken` v2 binary carrier decoding and in-memory Parley-vous scenario replay
//!   (admission, history resolution, baseline verification, branch execution, and
//!   `ken.branch-receipt/v1` attribution) with zero host filesystem or network access.
//! - Pure-Rust WebAssembly binary section parsing to audit compiled `.wasm` modules for
//!   undeclared host imports.
//!
//! # Examples
//!
//! ```
//! use std::sync::atomic::AtomicBool;
//! use ken_wasm_core::{WASM_REQUEST_VERSION, execute_request_bytes};
//!
//! let req = format!(
//!     r#"{{"version":"{WASM_REQUEST_VERSION}","operation":{{"kind":"listProfiles"}}}}"#
//! );
//! let resp = execute_request_bytes(req.as_bytes(), &AtomicBool::new(false));
//! let text = std::str::from_utf8(&resp).expect("canonical UTF-8 JCS");
//! assert!(text.contains("bunny.exact/v1"));
//! assert!(text.contains("ken.binary64.finite/v1"));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod adapter;
pub mod base64;
pub mod carrier_replay;
mod expected_result_json;
pub mod inspect;
pub mod parity_report;
pub mod profiles;
pub mod protocol;
pub mod reader_ops;
pub mod value_codec;

pub use adapter::{
    execute_request_bytes, execute_request_bytes_with_cancel_arc,
    execute_request_bytes_with_limits, execute_request_bytes_with_limits_and_cancel_arc,
};
pub use base64::{decode_base64_bounded, encode_base64};
pub use carrier_replay::{
    BaselineCarrierInputs, CARRIER_CLAIMS_PATH, CARRIER_CUT_FILES_PREFIX,
    CARRIER_CUT_INVENTORY_PATH, CARRIER_CUT_MANIFEST_PATH, CARRIER_SEGMENTS_PATH,
    CARRIER_SOURCE_HISTORY_PATH, CarrierExecutionProfileDoc, CarrierNumericProfileDoc,
    CarrierResolutionProfileDoc, CarrierSegmentRowsDoc, ScenarioCarrierInputs,
    build_baseline_investigation_carrier_v2_base64,
    build_baseline_investigation_carrier_v2_with_pinned_inputs_base64,
    build_scenario_carrier_v2_base64, decode_base64_carrier_v2, inspect_carrier_in_memory,
    replay_investigation_from_carrier, replay_investigation_from_carrier_with_cancel_arc,
    replay_scenario_from_carrier, replay_scenario_from_carrier_with_cancel_arc,
};
pub use inspect::{
    WASM_BINARY_MAGIC, WASM_BINARY_VERSION, WasmExport, WasmExportKind, WasmImport, WasmImportKind,
    WasmInspectError, WasmModuleInventory, inspect_wasm_module, verify_zero_host_imports,
};
pub use parity_report::{
    BranchSemanticCommitments, ExamHostEnvironment, HostParityVerdict, HostRuntimeTelemetry,
    ParityProbeComparison, REPLAY_PARITY_CORPUS_DOMAIN, REPLAY_PARITY_REPORT_VERSION,
    REPLAY_PARITY_SEMANTIC_DOMAIN, RankBoundaryStressSummary, ReplayParityReport,
    SemanticHostCommitment, SemanticProbeOutcome, build_replay_parity_report,
    compare_host_commitments, compute_semantic_commitment_digest, encode_parity_report_jcs,
};
pub use profiles::{
    NumericProfileEntry, resolve_numeric_profile, supported_numeric_profiles,
    verify_numeric_profile_binding,
};
pub use protocol::{
    DEFAULT_MAX_CUT_FILES, DEFAULT_MAX_INLINE_ROWS, DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES, EvaluateReaderOperationRequest, EvaluateReaderOperationResult,
    ExecuteQueryRequest, ExecuteQueryResult, InspectCarrierResult, ListProfilesResult,
    OFFLINE_QUESTION_DOMAIN, ReaderActionRequest, ReaderCoverageStatus, ReaderGroupDelta,
    ReaderOperationCapability, ReaderRetractionTarget, ReaderVisibleTarget,
    ReplayInvestigationRequest, ReplayInvestigationResult, ReplayMatchStatus,
    ReplayScenarioRequest, ReplayScenarioResult, WASM_REQUEST_DOMAIN, WASM_REQUEST_VERSION,
    WASM_RESPONSE_DOMAIN, WASM_RESPONSE_VERSION, WasmAdapterError, WasmAdmittedPlan,
    WasmClaimVerificationInput, WasmDeltaStrategy, WasmDisclosurePolicy, WasmErrorCode, WasmLimits,
    WasmOperation, WasmOrderStatKind, WasmRequest, WasmRequestBudgetOverrides, WasmResponse,
    WasmResponseError, WasmVerifierKey, WasmWitnessProof,
};
pub use reader_ops::{
    evaluate_reader_operation_from_carrier, evaluate_reader_operation_from_carrier_with_cancel_arc,
};
pub use value_codec::{
    WIRE_BINARY64_TAG, WireRowInput, WireRowOutput, decode_row_from_wire, encode_row_to_wire,
    encode_rows_to_wire, encode_value_to_wire, tagged_binary64_json, tagged_int_json,
    tagged_rational_json,
};
