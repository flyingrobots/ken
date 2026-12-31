//! Acceptance contract tests for `Z03` — Rehearse a disabled rollout with missing
//! policy or ledger state (`RFC 12` §5–§6, `DC06`, `DC08`, `EF10`, `ADR 0003`,
//! `flyingrobots/ken#131`).
//!
//! Structured into `ken_z03_contract::golden` and `ken_z03_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_z03_contract`
//! - `cargo test -p ken-bundle --test ken_z03_contract ken_z03_contract::golden`
//! - `cargo test -p ken-bundle --test ken_z03_contract ken_z03_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#131` (`Z03`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_z03_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_bundle::publisher::rollout::{
        CapabilityGateStatus, CapabilityProfile, CapabilityProfileRequest, ChecklistError,
        EvidenceFamily, EvidenceProbeId, GateBlockReason, LegacyV1ReceiptAnchor,
        NegativeControlProof, NegativeControlVerdict, ProbeVerdict, RELEASE_CHECKLIST_VERSION,
        ROLLOUT_REHEARSAL_REPORT_VERSION, RatifiedAdrId, ReleaseChecklist, ReleaseRolloutProfile,
        RetainedProbeRun, RolloutRehearsalVerdict, VersionPin, default_canonical_version_pins,
        rehearse_disabled_publisher_preserves_exposures,
        rehearse_lost_history_and_operator_recovery,
        rehearse_withdrawn_authority_preserves_exposures, verify_legacy_v1_receipt_readable,
    };
    use ken_bundle::publisher::{
        AdapterInterface, AnalysisLimits, AudienceRecord, BranchValueBasis, CandidateQuerySpec,
        CatalogPairBinding, ChildCandidateCarrier, ChildParentLinkPolicy, ChildPublishRequest,
        CommitCandidateInput, DisclosureClassifier, DisclosureContext, EffectiveInterval,
        ExpectedDeliverySubject, ExposureKind, FieldClassification, GrantEffect, HandoffRequest,
        HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome,
        HistoryResolutionReason, HistoryWatermarkCheck, InstrumentedSink, JoinCandidateSpec,
        LedgerPartition, ManagedChildPublisher, ManagedGateConfig, ManagedJoinPublicationGate,
        ManagedJoinSubmission, ManagedPublicResponse, ManagedPublicationGate,
        ManagedRetrySubmission, ManagedSubmission, OverlapIndex, OverlapIndexSpec,
        OverlapResolution, PriorExposureRecord, PrivilegedAuditLog, PrivilegedAuditReason,
        ProtectedHistoryLedger, PublisherDeliveryWorker, PublisherStore, QueryAccessState,
        RELEASE_BLOCKED_CODE, RELEASE_POLICY_VERSION, ReleaseAuthRequest, ReleaseAuthorizer,
        ReleaseCoverageBinding, ReleaseGrant, ReleaseMode, ReleasePolicy, ReleasePolicySpec,
        ReleaseVerdict, RendererApproval, SeparationEvidence, SessionExportState,
        StagedCandidateInput, StagedCarrierKind, StagedPublicationCandidate, StagingLimits,
        StagingOutcome, StagingRequest, StagingTarget, StoreInitConfig, SubmitterSecret,
        TrustedPolicyRegistry, WitnessAvailability, resolve_history_snapshot, stage_publication,
    };
    use ken_bundle::{
        BUNDLE_FORMAT_VERSION, BundleEntryInputV2, BundleKindV2, BundleLimits, BundleLimitsV2,
        BundleRoleV2, ChildAssemblyLimits, ChildAssemblyPolicy, ChildPresentationSpec,
        ChildScenarioSpec, PortableBundle, PortableBundleV2, assemble_staged_child_investigation,
        export_bundle, export_bundle_v2, import_bundle_to_dir, load_and_verify_from_dir,
        verify_bundle,
    };
    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_V2_VERSION, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, ExprV2,
        JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinEqualityPair, JoinKind, JoinNode,
        JoinOperand, JoinSide, Layer, ProjectedField, ProjectedFieldV2, QueryIr, QueryIrV2,
        QueryNode, QueryNodeV2, RelationRef, SemanticType,
    };
    use ken_delta::{
        BRANCH_RECEIPT_VERSION, BranchDeltaStatus, BranchLineageRecord, BranchReceipt,
        ScenarioIdentity, canonical_branch_lineage_jcs, canonical_branch_receipt_jcs,
        compute_scenario_digest, verify_branch_lineage,
    };
    use ken_exec::{DERIVATION_RECEIPT_VERSION, DerivationReceipt, ExecutionMetadata};
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, OverlayBinding, compute_assertion_overlay_digest,
        serialize_assertion_overlay_jcs,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde::Deserialize;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    const Z03_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/publisher/z03_rollout_rehearsal_cases.json");
    const DC03_BASE_CATALOG_JSON: &str =
        include_str!("../../../fixtures/publisher/dc03_catalog_base_v2.json");
    const DC03_COMPANION_JSON: &str =
        include_str!("../../../fixtures/publisher/dc03_evidence_companion_v1.json");
    const RFC11_BASE_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const RFC11_COMPANION_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ken-z03-contract-{label}-{}-{seq}",
                std::process::id()
            ));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            fs::create_dir_all(&path).expect("create z03 scratch dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if self.path.exists() {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    /// Deterministic seeded `XorShift64` PRNG (zero ambient randomness; seed logged on failure).
    struct SeededRng(u64);

    impl SeededRng {
        const fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("remainder fits usize")
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Z03Fixture {
        fixture_version: String,
        card: String,
        candidate_digest: String,
        owner_signoff_ref: String,
        legacy_v1_fixture: LegacyV1FixtureSpec,
        operational_rehearsal: OperationalRehearsalSpec,
        fuzz_config: FuzzConfigSpec,
        probe_catalog: Vec<ProbeCatalogEntrySpec>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LegacyV1FixtureSpec {
        receipt_doc_path: String,
        bundle_format_version: String,
        cut_digest: String,
        catalog_digest: String,
        query_ir_digest: String,
        numeric_profile: String,
        execution_profile: String,
        result_digest: String,
        lineage_digest: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct OperationalRehearsalSpec {
        issuer_id: String,
        policy_id: String,
        policy_revision: u64,
        provider_namespace: String,
        scope: String,
        principal: String,
        submitter_id: String,
        audience_public: String,
        audience_partner: String,
        audience_unentitled: String,
        domain_public: String,
        domain_partner: String,
        destination_public: String,
        destination_partner: String,
        evaluated_at_epoch_secs: i64,
        interval_start_epoch_secs: i64,
        interval_end_epoch_secs: i64,
        expired_at_epoch_secs: i64,
        protected_markers: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FuzzConfigSpec {
        stress_seed: u64,
        random_trials: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct NegativeControlSpec {
        control_id: String,
        suite_name: String,
        test_name: String,
        refusal_cases_executed: usize,
        proof_digest: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ProbeCatalogEntrySpec {
        probe: String,
        contract_suite: String,
        fixture_paths: Vec<String>,
        version_pins: BTreeMap<String, String>,
        cases_executed: usize,
        proof_digest: String,
        negative_controls: Vec<NegativeControlSpec>,
        summary: String,
    }

    fn load_fixture() -> Z03Fixture {
        serde_json::from_str(Z03_FIXTURE_JSON).expect("parse z03 rollout fixture")
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("resolve workspace root")
    }

    fn module_body<'a>(source: &'a str, module: &str) -> Result<&'a str, String> {
        let markers = [format!("mod {module}"), format!("pub mod {module}")];
        let start = markers
            .iter()
            .find_map(|marker| find_code(source, marker))
            .ok_or_else(|| format!("named module {module} is missing"))?;
        braced_body(source, start).ok_or_else(|| format!("named module {module} has no body"))
    }

    fn braced_body(source: &str, from: usize) -> Option<&str> {
        let open = find_code(&source[from..], "{").map(|offset| from + offset)?;
        let mut depth = 0_i32;
        let bytes = source.as_bytes();
        let mut index = open;
        while index < bytes.len() {
            if let Some(next) = skip_non_code(source, index) {
                index = next;
                continue;
            }
            match bytes[index] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&source[open + 1..index]);
                    }
                }
                _ => {}
            }
            index += 1;
        }
        None
    }

    fn find_code(source: &str, needle: &str) -> Option<usize> {
        let bytes = source.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if let Some(next) = skip_non_code(source, index) {
                index = next;
                continue;
            }
            if source[index..].starts_with(needle) && identifier_bounds_match(source, index, needle)
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn identifier_bounds_match(source: &str, index: usize, needle: &str) -> bool {
        let bytes = source.as_bytes();
        let needle_bytes = needle.as_bytes();
        if needle_bytes
            .first()
            .is_some_and(|byte| is_ident_byte(*byte))
            && index > 0
            && is_ident_byte(bytes[index - 1])
        {
            return false;
        }
        if needle_bytes.last().is_some_and(|byte| is_ident_byte(*byte))
            && bytes
                .get(index + needle.len())
                .is_some_and(|byte| is_ident_byte(*byte))
        {
            return false;
        }
        true
    }

    fn is_ident_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    fn skip_non_code(source: &str, index: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        if index >= bytes.len() {
            return None;
        }
        if source[index..].starts_with("//") {
            return Some(
                source[index..]
                    .find('\n')
                    .map_or(bytes.len(), |offset| index + offset + 1),
            );
        }
        if source[index..].starts_with("/*") {
            return Some(
                source[index + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |offset| index + 2 + offset + 2),
            );
        }
        if bytes[index] == b'r' {
            return skip_raw_string(source, index);
        }
        if bytes[index] == b'"' {
            return Some(skip_quoted(bytes, index, b'"'));
        }
        if bytes[index] == b'\'' && is_char_literal(bytes, index) {
            return Some(skip_quoted(bytes, index, b'\''));
        }
        None
    }

    fn skip_raw_string(source: &str, index: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        let mut cursor = index + 1;
        let mut hashes = 0_usize;
        while cursor < bytes.len() && bytes[cursor] == b'#' {
            hashes += 1;
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'"' {
            return None;
        }
        cursor += 1;
        let closer = format!("\"{}", "#".repeat(hashes));
        source[cursor..]
            .find(&closer)
            .map(|offset| cursor + offset + closer.len())
            .or(Some(bytes.len()))
    }

    fn is_char_literal(bytes: &[u8], index: usize) -> bool {
        let Some(&next) = bytes.get(index + 1) else {
            return false;
        };
        if next == b'\\' {
            return true;
        }
        bytes.get(index + 2) == Some(&b'\'')
    }

    fn skip_quoted(bytes: &[u8], index: usize, quote: u8) -> usize {
        let mut cursor = index + 1;
        while cursor < bytes.len() {
            if bytes[cursor] == b'\\' {
                cursor = cursor.saturating_add(2);
                continue;
            }
            if bytes[cursor] == quote {
                return cursor + 1;
            }
            cursor += 1;
        }
        bytes.len()
    }

    fn inspect_named_run(root: &Path, suite_name: &str, test_name: &str) -> Result<(), String> {
        let source = fs::read_to_string(root.join(suite_name))
            .map_err(|err| format!("cannot read named suite {suite_name}: {err}"))?;
        let segments: Vec<&str> = test_name.split("::").collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            return Err(format!("named run {test_name} has an empty path segment"));
        }
        let (leaf, parents) = segments
            .split_last()
            .ok_or_else(|| format!("named run {test_name} is empty"))?;
        let mut body = source.as_str();
        for module in parents {
            body = module_body(body, module)?;
        }
        if let Ok(module) = module_body(body, leaf) {
            if contains_ignore_attribute(module) {
                return Err(format!(
                    "named run {test_name} in {suite_name} contains an ignored test"
                ));
            }
            if find_code(module, "#[test]").is_none() {
                return Err(format!(
                    "named run {test_name} in {suite_name} declares no executable test"
                ));
            }
            return Ok(());
        }
        inspect_named_function(body, leaf, test_name, suite_name)
    }

    fn inspect_named_function(
        body: &str,
        leaf: &str,
        test_name: &str,
        suite_name: &str,
    ) -> Result<(), String> {
        let marker = format!("fn {leaf}");
        let Some(start) = find_code(body, &marker) else {
            return Err(format!(
                "named run {test_name} is missing from {suite_name}"
            ));
        };
        let attr_window = attached_function_prefix(&body[..start]);
        if contains_ignore_attribute(attr_window) {
            return Err(format!(
                "named run {test_name} in {suite_name} contains an ignored test"
            ));
        }
        let function_body = braced_body(body, start)
            .ok_or_else(|| format!("named run {test_name} in {suite_name} has no function body"))?;
        if contains_ignore_attribute(function_body) {
            return Err(format!(
                "named run {test_name} in {suite_name} contains an ignored test"
            ));
        }
        if find_code(attr_window, "#[test]").is_none() {
            return Err(format!(
                "named run {test_name} in {suite_name} declares no executable test"
            ));
        }
        Ok(())
    }

    fn attached_function_prefix(prefix: &str) -> &str {
        let bytes = prefix.as_bytes();
        let mut index = 0;
        let mut attached_start = 0;
        while index < bytes.len() {
            if bytes[index].is_ascii_whitespace() {
                index += 1;
                continue;
            }
            if let Some(next) = skip_comment(prefix, index) {
                index = next;
                continue;
            }
            if bytes[index] == b'#'
                && let Some((_, end)) = attribute_body_at(prefix, index)
            {
                index = end;
                continue;
            }
            if let Some(end) = function_qualifier_end(prefix, index) {
                index = end;
                continue;
            }
            index = skip_unrelated_prefix_token(prefix, index);
            attached_start = index;
        }
        &prefix[attached_start..]
    }

    fn skip_comment(source: &str, index: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        if source[index..].starts_with("//") {
            return Some(
                source[index..]
                    .find('\n')
                    .map_or(bytes.len(), |offset| index + offset + 1),
            );
        }
        if source[index..].starts_with("/*") {
            return Some(
                source[index + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |offset| index + 2 + offset + 2),
            );
        }
        None
    }

    fn skip_unrelated_prefix_token(source: &str, index: usize) -> usize {
        if let Some(next) = skip_non_code(source, index) {
            return next;
        }
        index + source[index..].chars().next().map_or(1, char::len_utf8)
    }

    fn function_qualifier_end(source: &str, index: usize) -> Option<usize> {
        let rest = source.get(index..)?;
        for word in ["async", "const", "unsafe"] {
            if let Some(len) = identifier_len(rest, word) {
                return Some(index + len);
            }
        }
        if let Some(len) = identifier_len(rest, "extern") {
            let mut cursor = skip_ascii_whitespace(source.as_bytes(), index + len);
            if source.as_bytes().get(cursor) == Some(&b'"') {
                cursor = skip_quoted(source.as_bytes(), cursor, b'"');
            }
            return Some(cursor);
        }
        let len = identifier_len(rest, "pub")?;
        let mut cursor = skip_ascii_whitespace(source.as_bytes(), index + len);
        if source.as_bytes().get(cursor) == Some(&b'(') {
            cursor = skip_balanced_parens(source, cursor)?;
        }
        Some(cursor)
    }

    fn identifier_len(rest: &str, word: &str) -> Option<usize> {
        if !rest.starts_with(word) {
            return None;
        }
        let next = rest[word.len()..].chars().next();
        if next.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
            return None;
        }
        Some(word.len())
    }

    fn skip_balanced_parens(source: &str, open: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        let mut depth = 0_i32;
        let mut cursor = open;
        while cursor < bytes.len() {
            if let Some(next) = skip_non_code(source, cursor) {
                cursor = next;
                continue;
            }
            match bytes[cursor] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(cursor + 1);
                    }
                }
                _ => {}
            }
            cursor += 1;
        }
        None
    }

    fn contains_ignore_attribute(source: &str) -> bool {
        let bytes = source.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if let Some(next) = skip_non_code(source, index) {
                index = next;
                continue;
            }
            if bytes[index] == b'#'
                && let Some((body, end)) = attribute_body_at(source, index)
            {
                if attribute_marks_ignored(body) {
                    return true;
                }
                index = end;
                continue;
            }
            index += 1;
        }
        false
    }

    fn attribute_body_at(source: &str, hash: usize) -> Option<(&str, usize)> {
        let bytes = source.as_bytes();
        let mut cursor = hash.checked_add(1)?;
        cursor = skip_ascii_whitespace(bytes, cursor);
        if bytes.get(cursor) == Some(&b'!') {
            cursor = skip_ascii_whitespace(bytes, cursor.checked_add(1)?);
        }
        if bytes.get(cursor) != Some(&b'[') {
            return None;
        }
        let body_start = cursor.checked_add(1)?;
        let mut depth = 1_i32;
        cursor = body_start;
        while cursor < bytes.len() {
            if let Some(next) = skip_non_code(source, cursor) {
                cursor = next;
                continue;
            }
            match bytes[cursor] {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((&source[body_start..cursor], cursor + 1));
                    }
                }
                _ => {}
            }
            cursor += 1;
        }
        None
    }

    fn skip_ascii_whitespace(bytes: &[u8], mut index: usize) -> usize {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        index
    }

    fn attribute_marks_ignored(body: &str) -> bool {
        let body = body.trim();
        if meta_is_ignore(body) {
            return true;
        }
        let Some(inner) = cfg_attr_arguments(body) else {
            return false;
        };
        split_top_level_commas(inner)
            .into_iter()
            .skip(1)
            .any(attribute_marks_ignored)
    }

    fn cfg_attr_arguments(body: &str) -> Option<&str> {
        let rest = body.strip_prefix("cfg_attr")?.trim_start();
        let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
        Some(inner)
    }

    fn meta_is_ignore(meta: &str) -> bool {
        let Some(rest) = meta.trim().strip_prefix("ignore") else {
            return false;
        };
        let rest = rest.trim_start();
        rest.is_empty() || rest.starts_with('=')
    }

    fn split_top_level_commas(source: &str) -> Vec<&str> {
        let bytes = source.as_bytes();
        let mut parts = Vec::new();
        let mut start = 0;
        let mut depth = 0_i32;
        let mut index = 0;
        while index < bytes.len() {
            if let Some(next) = skip_non_code(source, index) {
                index = next;
                continue;
            }
            match bytes[index] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(source[start..index].trim());
                    start = index + 1;
                }
                _ => {}
            }
            index += 1;
        }
        parts.push(source[start..].trim());
        parts
    }

    fn build_legacy_v1_bundle(fx: &Z03Fixture) -> PortableBundle {
        let v1 = &fx.legacy_v1_fixture;
        let files = BTreeMap::from([
            (
                "catalog.json".to_owned(),
                br#"{"format":"wesley-data-catalog/v2"}"#.to_vec(),
            ),
            (
                "cut/events.jsonl".to_owned(),
                b"{\"id\":1,\"views\":330}\n".to_vec(),
            ),
            (
                "query.ir.json".to_owned(),
                br#"{"version":"data-query-ir/v1"}"#.to_vec(),
            ),
        ]);
        export_bundle(
            &v1.cut_digest,
            &v1.catalog_digest,
            &v1.query_ir_digest,
            &v1.numeric_profile,
            &v1.execution_profile,
            &v1.result_digest,
            &v1.lineage_digest,
            files,
            &[],
            BundleLimits::default(),
        )
        .expect("export legacy v1 G6 bundle")
    }

    fn opt_in_with_prerequisites(
        profile: CapabilityProfile,
        owner_signoff_ref: &str,
    ) -> ReleaseRolloutProfile {
        let mut req = ReleaseRolloutProfile::all_disabled();
        let mut stack = vec![profile];
        let mut to_enable = BTreeSet::new();
        while let Some(current) = stack.pop() {
            if to_enable.insert(current) {
                for &prereq in current.prerequisite_profiles() {
                    stack.push(prereq);
                }
            }
        }
        for target in to_enable {
            req.set_profile(CapabilityProfileRequest::opt_in(
                target,
                owner_signoff_ref.to_owned(),
            ));
        }
        req
    }

    fn build_complete_checklist(fx: &Z03Fixture, v1_bundle: &PortableBundle) -> ReleaseChecklist {
        let version_pins = default_canonical_version_pins();
        let mut probe_runs = BTreeMap::new();
        for entry in &fx.probe_catalog {
            let probe = EvidenceProbeId::parse(&entry.probe)
                .unwrap_or_else(|| panic!("unknown probe ID in fixture: {}", entry.probe));
            let negative_controls = entry
                .negative_controls
                .iter()
                .map(|nc| NegativeControlProof {
                    control_id: nc.control_id.clone(),
                    suite_name: nc.suite_name.clone(),
                    test_name: nc.test_name.clone(),
                    verdict: NegativeControlVerdict::VerifiedDenial,
                    refusal_cases_executed: nc.refusal_cases_executed,
                    unexpected_allows: 0,
                    delivered_bytes_on_refusal: 0,
                    proof_digest: nc.proof_digest.clone(),
                })
                .collect();
            probe_runs.insert(
                probe,
                RetainedProbeRun {
                    probe,
                    verdict: ProbeVerdict::Pass,
                    candidate_digest: fx.candidate_digest.clone(),
                    contract_suite: entry.contract_suite.clone(),
                    fixture_paths: entry.fixture_paths.clone(),
                    version_pins: entry.version_pins.clone(),
                    cases_executed: entry.cases_executed,
                    cases_skipped: 0,
                    cases_ignored: 0,
                    cases_failed: 0,
                    proof_digest: entry.proof_digest.clone(),
                    negative_controls,
                    summary: entry.summary.clone(),
                },
            );
        }

        let legacy_anchor = LegacyV1ReceiptAnchor {
            receipt_doc_path: fx.legacy_v1_fixture.receipt_doc_path.clone(),
            bundle_format_version: fx.legacy_v1_fixture.bundle_format_version.clone(),
            manifest_digest: v1_bundle.manifest.manifest_digest.clone(),
        };

        ReleaseChecklist::seal(
            fx.candidate_digest.clone(),
            legacy_anchor,
            RatifiedAdrId::ALL.into_iter().collect(),
            version_pins,
            probe_runs,
        )
        .expect("seal complete Z03 release checklist")
    }

    fn load_clinic_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(DC03_BASE_CATALOG_JSON, DC03_COMPANION_JSON)
            .expect("load clinic catalog pair")
    }

    fn load_commerce_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(RFC11_BASE_JSON, RFC11_COMPANION_JSON)
            .expect("load commerce catalog pair")
    }

    fn build_rehearsal_policy(
        fx: &OperationalRehearsalSpec,
        pair: &CheckedCatalogPair,
        grant_effect: Option<GrantEffect>,
        protected_facts: BTreeSet<String>,
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair binding");
        let effective_interval =
            EffectiveInterval::new(fx.interval_start_epoch_secs, fx.interval_end_epoch_secs)
                .expect("effective interval");
        let grants = grant_effect
            .map(|effect| {
                vec![ReleaseGrant {
                    grant_id: "grant.z03.partner".to_owned(),
                    effect,
                    effective_interval,
                    mode: ReleaseMode::PublicMaterial,
                    principals: BTreeSet::from([fx.principal.clone()]),
                    audience: fx.audience_partner.clone(),
                    purpose: "purpose.public-report".to_owned(),
                    destination: fx.destination_partner.clone(),
                    operations: BTreeSet::from(["export_bundle".to_owned()]),
                    catalog_pair: catalog_pair.clone(),
                    scopes: BTreeSet::from([fx.scope.clone()]),
                    allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                    allowed_relationships: BTreeSet::new(),
                    allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                    allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                    distribution_conditions: if effect == GrantEffect::Allow {
                        BTreeSet::from(["cond.no-redistribution".to_owned()])
                    } else {
                        BTreeSet::new()
                    },
                }]
            })
            .unwrap_or_default();

        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: RELEASE_POLICY_VERSION.to_owned(),
            policy_id: fx.policy_id.clone(),
            revision: fx.policy_revision,
            issuer: fx.issuer_id.clone(),
            effective_interval,
            permitted_principals: BTreeSet::from([fx.principal.clone()]),
            permitted_audiences: BTreeSet::from([
                fx.audience_public.clone(),
                fx.audience_partner.clone(),
                fx.audience_unentitled.clone(),
            ]),
            permitted_purposes: BTreeSet::from(["purpose.public-report".to_owned()]),
            permitted_destinations: BTreeSet::from([
                fx.destination_public.clone(),
                fx.destination_partner.clone(),
            ]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from([fx.provider_namespace.clone()]),
            permitted_cut_scopes: BTreeSet::from([fx.scope.clone()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from(["clinic.record/v1".to_owned()]),
            exportable_fields: BTreeSet::from(["display_name".to_owned()]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: fx.domain_partner.clone(),
            protected_facts,
            review_triggers: BTreeSet::new(),
            analysis_limits: AnalysisLimits {
                max_units: 10_000,
                max_cells: 128,
                max_bytes: 16 * 1024 * 1024,
                max_work_steps: 250_000,
            },
            field_classifications: BTreeMap::from([(
                "display_name".to_owned(),
                FieldClassification::Public,
            )]),
            restricted_aggregate: None,
            grants,
        })
        .expect("build rehearsal policy")
    }

    fn build_overlap_index(fx: &OperationalRehearsalSpec) -> OverlapIndex {
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::from([fx.domain_public.clone()]),
            audiences: vec![
                AudienceRecord {
                    audience_id: fx.audience_partner.clone(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([fx.domain_partner.clone()]),
                    collusion_groups: BTreeSet::from(["cg.z03.partner".to_owned()]),
                    policy_namespaces: BTreeSet::from(["ns.z03".to_owned()]),
                    separation: SeparationEvidence::VerifiedDisjoint {
                        attestation_id: "att.z03.partner".to_owned(),
                        attested_by: fx.issuer_id.clone(),
                    },
                },
                AudienceRecord {
                    audience_id: fx.audience_public.clone(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([fx.domain_public.clone()]),
                    collusion_groups: BTreeSet::from(["cg.z03.public".to_owned()]),
                    policy_namespaces: BTreeSet::from(["ns.z03".to_owned()]),
                    separation: SeparationEvidence::VerifiedDisjoint {
                        attestation_id: "att.z03.public".to_owned(),
                        attested_by: fx.issuer_id.clone(),
                    },
                },
                AudienceRecord {
                    audience_id: fx.audience_unentitled.clone(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([fx.domain_partner.clone()]),
                    collusion_groups: BTreeSet::from(["cg.z03.unentitled".to_owned()]),
                    policy_namespaces: BTreeSet::from(["ns.z03".to_owned()]),
                    separation: SeparationEvidence::VerifiedDisjoint {
                        attestation_id: "att.z03.unentitled".to_owned(),
                        attested_by: fx.issuer_id.clone(),
                    },
                },
            ],
            edges: Vec::new(),
        })
        .expect("build z03 overlap index")
    }

    fn build_auth_request(
        fx: &OperationalRehearsalSpec,
        pair: &CheckedCatalogPair,
        audience: &str,
        destination: &str,
        evaluated_at_epoch_secs: i64,
        history_availability: HistoryAvailability,
    ) -> ReleaseAuthRequest {
        ReleaseAuthRequest {
            policy_id: fx.policy_id.clone(),
            policy_revision: fx.policy_revision,
            principal: fx.principal.clone(),
            audience: audience.to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: destination.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair binding"),
            provider_namespace: fx.provider_namespace.clone(),
            scope: fx.scope.clone(),
            mode: ReleaseMode::PublicMaterial,
            requested_fields: BTreeSet::from(["display_name".to_owned()]),
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            output_shape: "bundle.portable/v2".to_owned(),
            template: "template.ken-v2/v1".to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability,
            active_review_triggers: BTreeSet::new(),
        }
    }

    fn build_candidate_query() -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: "ClinicPublicRoster".to_owned(),
            query: QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            name: "ClinicRoster".to_owned(),
                            layer: Layer::Silver,
                            schema_digest: None,
                        },
                    }),
                    fields: vec![ProjectedField {
                        alias: "label".to_owned(),
                        expr: Expr::Field {
                            field_id: "display_name".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            },
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    fn build_public_bundle(tag: &str) -> PortableBundleV2 {
        let result_json =
            canonicalize_value_jcs(&json!({ "label": format!("Ward {tag}") })).expect("jcs");
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            vec![
                BundleEntryInputV2::Embedded {
                    path: "query/public.json".to_owned(),
                    role: BundleRoleV2::Query,
                    bytes: format!("{{\"label\":\"Ward {tag}\"}}").into_bytes(),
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
                    bytes: format!("{{\"pinned\":\"Ward {tag}\"}}").into_bytes(),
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
            ],
            BundleLimitsV2::default(),
        )
        .expect("export public v2 bundle")
    }

    fn renderer_approval() -> RendererApproval {
        RendererApproval {
            template_id: "template.ken-v2/v1".to_owned(),
            output_shape: "bundle.portable/v2".to_owned(),
            carrier_kind: StagedCarrierKind::KenBinaryV2,
            approved_shell_version: None,
            approved_wasm_sha256: None,
            approved_script_sha256_integrity: None,
            approved_style_sha256_integrity: None,
            approved_worker_sha256: None,
            allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
            allow_nested_carriers: false,
            allow_external_entries: false,
        }
    }

    fn established_coverage() -> ReleaseCoverageBinding {
        ReleaseCoverageBinding {
            query_access: QueryAccessState::Established,
            coverage_decision_digest: None,
            footprint_digest: None,
            operation_kind: None,
        }
    }

    fn stage_public_candidate(
        issuer_id: &str,
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query_spec: &CandidateQuerySpec,
        bundle: &PortableBundleV2,
        markers: BTreeSet<String>,
    ) -> StagedPublicationCandidate {
        let mut registry = TrustedPolicyRegistry::new([issuer_id.to_owned()]);
        registry
            .register_policy(policy.clone())
            .expect("register policy");
        let authorizer = ReleaseAuthorizer::new(registry);
        let context = DisclosureContext {
            prior_releases: Vec::new(),
            auxiliary_associations: Vec::new(),
            trusted_association_labels: BTreeMap::new(),
        };
        let disclosure = DisclosureClassifier::new()
            .evaluate(pair, &authorizer, auth_req, query_spec, &context)
            .expect("classify public candidate");
        assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);
        let StagingOutcome::Staged(staged) = stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle,
            renderer: &renderer_approval(),
            target: &StagingTarget::KenBinaryV2,
            protected_markers: markers,
            limits: StagingLimits::default(),
        })
        .expect("stage publication") else {
            panic!("expected staged public candidate");
        };
        *staged
    }

    fn build_commit_candidate<'a>(
        request_id: &str,
        artifact_name: &str,
        auth_request: &'a ReleaseAuthRequest,
        catalog_pair: &'a CheckedCatalogPair,
        candidate_queries: &'a [CandidateQuerySpec],
        trusted_association_labels: &'a BTreeMap<String, String>,
        history_request: &'a HistoryQueryRequest,
        staged: &'a StagedPublicationCandidate,
        recorded_at_epoch_secs: i64,
    ) -> CommitCandidateInput<'a> {
        CommitCandidateInput {
            request_id: request_id.to_owned(),
            package_id: None,
            artifact_name: artifact_name.to_owned(),
            auth_request,
            catalog_pair,
            candidate_queries,
            auxiliary_associations: &[],
            trusted_association_labels,
            coverage: established_coverage(),
            source_cut_digests: BTreeSet::from(["a".repeat(64)]),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            history_request,
            staged_candidate: StagedCandidateInput::Staged(staged),
            restricted_composition: None,
            cross_policy_comparison: None,
            non_restricted_witness: None,
            recorded_at_epoch_secs,
        }
    }

    fn init_store(
        dir: &TempDirGuard,
        fx: &OperationalRehearsalSpec,
        policy: &ReleasePolicy,
        store_id: &str,
        publication_enabled: bool,
    ) -> PublisherStore {
        let mut init_cfg = StoreInitConfig::new(
            store_id,
            BTreeSet::from([fx.issuer_id.clone()]),
            vec![policy.clone()],
            build_overlap_index(fx),
        );
        init_cfg.initial_domains =
            BTreeSet::from([fx.domain_public.clone(), fx.domain_partner.clone()]);
        init_cfg.publication_enabled = publication_enabled;
        PublisherStore::initialize(dir.path(), init_cfg).expect("init publisher store")
    }

    mod golden {
        use super::*;

        #[test]
        fn all_evidence_families_have_named_runs_version_pins_and_negative_controls_and_v1_reads_cleanly()
         {
            let fx = load_fixture();
            assert_eq!(fx.fixture_version, "ken.z03-rollout-rehearsal-fixture/v1");
            assert_eq!(fx.card, "Z03");

            let root = repo_root();
            let v1_bundle = build_legacy_v1_bundle(&fx);

            // Verify every cited contract suite, fixture path, and legacy G6 receipt doc resolves on disk.
            assert!(
                root.join(&fx.legacy_v1_fixture.receipt_doc_path).is_file(),
                "legacy G6 receipt doc must exist on disk"
            );
            for entry in &fx.probe_catalog {
                assert!(
                    root.join(&entry.contract_suite).is_file(),
                    "contract suite missing on disk: {}",
                    entry.contract_suite
                );
                assert!(
                    !entry.fixture_paths.is_empty(),
                    "probe {} must cite at least one fixture",
                    entry.probe
                );
                for fixture_path in &entry.fixture_paths {
                    assert!(
                        root.join(fixture_path).is_file(),
                        "fixture path missing on disk for {}: {fixture_path}",
                        entry.probe
                    );
                }
                assert!(
                    !entry.negative_controls.is_empty(),
                    "probe {} must have at least one independent negative control",
                    entry.probe
                );
                for nc in &entry.negative_controls {
                    assert!(
                        root.join(&nc.suite_name).is_file(),
                        "negative control suite missing on disk for {}: {}",
                        entry.probe,
                        nc.suite_name
                    );
                    inspect_named_run(&root, &nc.suite_name, &nc.test_name).unwrap_or_else(|err| {
                        panic!(
                            "probe {} negative control {} is not an executable named run: {err}",
                            entry.probe, nc.control_id
                        )
                    });
                }
                let suite_stem = Path::new(&entry.contract_suite)
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .expect("contract suite file stem");
                inspect_named_run(
                    &root,
                    &entry.contract_suite,
                    &format!("{suite_stem}::golden"),
                )
                .unwrap_or_else(|err| {
                    panic!(
                        "probe {} contract suite golden run is missing or ignored: {err}",
                        entry.probe
                    )
                });
            }

            // Build the tamper-evident checklist covering all 34 probes across all 4 evidence families.
            let checklist = build_complete_checklist(&fx, &v1_bundle);
            assert_eq!(checklist.version, RELEASE_CHECKLIST_VERSION);
            assert_eq!(checklist.probe_runs.len(), EvidenceProbeId::ALL.len());
            for probe in EvidenceProbeId::ALL {
                let run = checklist.probe_runs.get(&probe).expect("probe run");
                let required: BTreeSet<&str> =
                    probe.required_version_pin_keys().iter().copied().collect();
                let declared: BTreeSet<&str> =
                    run.version_pins.keys().map(String::as_str).collect();
                assert_eq!(
                    declared,
                    required,
                    "probe {} retained pins must match its required component keys",
                    probe.as_str()
                );
            }
            for family in EvidenceFamily::ALL {
                let family_probes: Vec<_> = EvidenceProbeId::ALL
                    .into_iter()
                    .filter(|p| p.family() == family)
                    .collect();
                assert!(
                    !family_probes.is_empty(),
                    "family {} must contain probes",
                    family.as_str()
                );
                for probe in family_probes {
                    assert!(
                        checklist.probe_runs.contains_key(&probe),
                        "checklist must include probe {}",
                        probe.as_str()
                    );
                }
            }

            let expected_pins = default_canonical_version_pins();
            checklist
                .verify_integrity(&fx.candidate_digest)
                .expect("complete checklist integrity");

            // 1. Default rollout profile keeps EVERY new capability disabled (no default production enablement).
            let default_rollout = ReleaseRolloutProfile::default();
            for profile in CapabilityProfile::ALL {
                assert!(
                    !profile.default_enabled(),
                    "capability {} must default to disabled",
                    profile.as_str()
                );
                assert!(
                    !default_rollout.is_requested_enabled(profile),
                    "default rollout must keep {} disabled",
                    profile.as_str()
                );
            }
            let disabled_eval =
                checklist.evaluate_rollout(&default_rollout, &fx.candidate_digest, &expected_pins);
            assert_eq!(
                disabled_eval.overall_verdict,
                RolloutRehearsalVerdict::Passed
            );
            assert!(disabled_eval.enabled_capabilities.is_empty());
            assert!(disabled_eval.blocked_enablement_requests.is_empty());
            assert!(disabled_eval.legacy_v1_preserved);

            // 2. With complete verified proofs + version pins + explicit owner signoff, each capability can ship.
            let mut full_opt_in = ReleaseRolloutProfile::all_disabled();
            for profile in CapabilityProfile::ALL {
                full_opt_in.set_profile(CapabilityProfileRequest::opt_in(
                    profile,
                    fx.owner_signoff_ref.clone(),
                ));
            }
            let enabled_eval =
                checklist.evaluate_rollout(&full_opt_in, &fx.candidate_digest, &expected_pins);
            assert_eq!(
                enabled_eval.overall_verdict,
                RolloutRehearsalVerdict::Passed
            );
            assert_eq!(
                enabled_eval.enabled_capabilities.len(),
                CapabilityProfile::ALL.len()
            );
            assert!(enabled_eval.blocked_enablement_requests.is_empty());
            assert!(enabled_eval.legacy_v1_preserved);
            let eval_digest = enabled_eval
                .canonical_digest()
                .expect("canonical evaluation digest");
            assert_eq!(eval_digest.len(), 64);

            // 3. Legacy v1 (G6) receipt reads cleanly unchanged alongside the complete exam index.
            let v1_report = verify_legacy_v1_receipt_readable(
                &v1_bundle,
                &checklist.legacy_v1_anchor,
                BundleLimits::default(),
            )
            .expect("legacy v1 G6 receipt remains readable");
            assert_eq!(v1_report.bundle_format_version, BUNDLE_FORMAT_VERSION);
            assert_eq!(
                v1_report.manifest_digest,
                v1_bundle.manifest.manifest_digest
            );
            assert!(v1_report.offline_complete);

            // Also verify relocated disk reload of the legacy v1 bundle.
            let dir = TempDirGuard::new("golden-v1-reload");
            let manifest = import_bundle_to_dir(&v1_bundle, dir.path(), BundleLimits::default())
                .expect("import v1");
            let reloaded = load_and_verify_from_dir(dir.path(), &manifest, BundleLimits::default())
                .expect("reload v1");
            assert_eq!(reloaded, v1_bundle);
            verify_bundle(&reloaded, BundleLimits::default()).expect("verify reloaded v1");
        }

        #[test]
        fn operational_entitled_delivery_and_clean_rollback_preserve_exposures_and_v1() {
            let fx = load_fixture();
            let op = &fx.operational_rehearsal;
            let pair = load_clinic_pair();
            let policy =
                build_rehearsal_policy(op, &pair, Some(GrantEffect::Allow), BTreeSet::new());
            let dir = TempDirGuard::new("golden-op-rollback");
            let store = init_store(&dir, op, &policy, "store.z03.golden-op", true);

            let submitter_secret = SubmitterSecret::new("z03-submitter-secret");
            let audit_secret = SubmitterSecret::new("z03-audit-secret");
            let operator_secret = SubmitterSecret::new("z03-operator-secret");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&op.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_operator_secret(operator_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);

            // Deliver one entitled candidate first so committed exposures exist before rollback.
            let auth_req = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let query_spec = build_candidate_query();
            let bundle = build_public_bundle("Alpha");
            let staged = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle,
                op.protected_markers.iter().cloned().collect(),
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                &op.audience_partner,
                "ward_alpha.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let mut sink = InstrumentedSink::new(&op.destination_partner);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            let empty_labels = BTreeMap::new();

            let initial = gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: build_commit_candidate(
                        "req.z03.initial-allow",
                        "ward_alpha.ken",
                        &auth_req,
                        &pair,
                        std::slice::from_ref(&query_spec),
                        &empty_labels,
                        &history_req,
                        &staged,
                        op.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink,
                &mut audit_log,
            );
            assert!(initial.public_response.is_allowed());
            assert!(sink.total_bytes_written() > 0);
            let exposures_before = store.read_snapshot().expect("snap").total_exposure_count();
            assert!(exposures_before >= 1);

            // Rehearse disabled-publisher rollback preserving all earlier exposures with 0 new bytes.
            let bundle_2 = build_public_bundle("Beta");
            let staged_2 = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle_2,
                op.protected_markers.iter().cloned().collect(),
            );
            let follow_up_submission = ManagedSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                candidate: build_commit_candidate(
                    "req.z03.after-rollback",
                    "ward_beta.ken",
                    &auth_req,
                    &pair,
                    std::slice::from_ref(&query_spec),
                    &empty_labels,
                    &history_req,
                    &staged_2,
                    op.evaluated_at_epoch_secs + 10,
                ),
            };

            let rehearsal = rehearse_disabled_publisher_preserves_exposures(
                &gate,
                &operator_secret,
                &follow_up_submission,
                &mut sink,
                &mut audit_log,
                &audit_secret,
            )
            .expect("disabled publisher rollback rehearsal");

            assert_eq!(rehearsal.version, ROLLOUT_REHEARSAL_REPORT_VERSION);
            assert_eq!(rehearsal.public_refusal_code, RELEASE_BLOCKED_CODE);
            assert_eq!(rehearsal.new_delivered_bytes, 0);
            assert_eq!(rehearsal.exposures_before, exposures_before);
            assert_eq!(rehearsal.exposures_after, exposures_before);
            assert!(rehearsal.exposures_preserved);
            assert!(!rehearsal.store_publication_enabled_after);

            // Legacy v1 receipt still verifies cleanly after rollback.
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let checklist = build_complete_checklist(&fx, &v1_bundle);
            verify_legacy_v1_receipt_readable(
                &v1_bundle,
                &checklist.legacy_v1_anchor,
                BundleLimits::default(),
            )
            .expect("legacy v1 remains readable after rollback");
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn skipped_ignored_missing_or_leaking_negative_control_blocks_capability_even_when_probe_passes()
         {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();

            let broken_verdicts = [
                NegativeControlVerdict::Missing,
                NegativeControlVerdict::Skipped,
                NegativeControlVerdict::Ignored,
                NegativeControlVerdict::FailedToDeny,
            ];

            for bad_verdict in broken_verdicts {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Dc08)
                    .expect("DC08 run")
                    .negative_controls[0]
                    .verdict = bad_verdict;
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal digest");

                let req = opt_in_with_prerequisites(
                    CapabilityProfile::ManagedDelivery,
                    &fx.owner_signoff_ref,
                );
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(
                    eval.overall_verdict,
                    RolloutRehearsalVerdict::Blocked,
                    "aggregate-green probe with {bad_verdict:?} negative control MUST block ManagedDelivery"
                );
                assert!(
                    !eval
                        .enabled_capabilities
                        .contains(&CapabilityProfile::ManagedDelivery)
                );
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::ManagedDelivery)
                    .expect("blocked reasons");
                assert!(
                    reasons.iter().any(|r| matches!(
                        r,
                        GateBlockReason::NegativeControlNotVerified {
                            probe: EvidenceProbeId::Dc08,
                            ..
                        }
                    )),
                    "expected NegativeControlNotVerified for {bad_verdict:?}, got {reasons:?}"
                );
                assert!(eval.legacy_v1_preserved);
            }

            // Delivered bytes > 0 on a negative control ALSO blocks enablement!
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef10)
                    .expect("EF10 run")
                    .negative_controls[0]
                    .delivered_bytes_on_refusal = 1;
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal digest");

                let req = opt_in_with_prerequisites(
                    CapabilityProfile::ManagedDelivery,
                    &fx.owner_signoff_ref,
                );
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(
                    !eval
                        .enabled_capabilities
                        .contains(&CapabilityProfile::ManagedDelivery)
                );
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::ManagedDelivery)
                    .expect("blocked reasons");
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    GateBlockReason::NegativeControlNotVerified {
                        probe: EvidenceProbeId::Ef10,
                        ..
                    }
                )));
            }

            // Empty negative controls list ALSO blocks enablement!
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Dc06)
                    .expect("DC06 run")
                    .negative_controls
                    .clear();
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal digest");

                let req = opt_in_with_prerequisites(
                    CapabilityProfile::ManagedDelivery,
                    &fx.owner_signoff_ref,
                );
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(
                    !eval
                        .enabled_capabilities
                        .contains(&CapabilityProfile::ManagedDelivery)
                );
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::ManagedDelivery)
                    .expect("blocked reasons");
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    GateBlockReason::MissingNegativeControl {
                        probe: EvidenceProbeId::Dc06,
                    }
                )));
            }

            // Skipped or ignored test cases on a passing probe run ALSO block enablement!
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef01)
                    .expect("EF01 run")
                    .cases_skipped = 1;
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal digest");

                let mut req = ReleaseRolloutProfile::all_disabled();
                req.set_profile(CapabilityProfileRequest::opt_in(
                    CapabilityProfile::EvidenceBackedExecution,
                    fx.owner_signoff_ref.clone(),
                ));
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
            }
        }

        #[test]
        fn missing_owner_signoff_version_pin_mismatch_and_tampered_index_fail_rehearsal() {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();

            // 1. Missing owner signoff blocks enablement (no default production enablement).
            {
                let checklist = build_complete_checklist(&fx, &v1_bundle);
                let mut req = opt_in_with_prerequisites(
                    CapabilityProfile::EvidenceBackedExecution,
                    &fx.owner_signoff_ref,
                );
                req.set_profile(CapabilityProfileRequest {
                    profile: CapabilityProfile::ManagedDelivery,
                    enabled: true,
                    owner_signoff_ref: None,
                });
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::ManagedDelivery)
                    .expect("missing signoff reason");
                assert_eq!(
                    reasons,
                    &vec![GateBlockReason::MissingOwnerSignoff {
                        profile: CapabilityProfile::ManagedDelivery
                    }]
                );
            }

            // 2. Version-pin mismatch blocks enablement.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist.version_pins.insert(
                    "release_policy".to_owned(),
                    VersionPin {
                        component: "release_policy".to_owned(),
                        schema_version: "ken.release-policy/v0-stale".to_owned(),
                        expected_digest_or_tag: "stale-tag".to_owned(),
                    },
                );
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let req = opt_in_with_prerequisites(
                    CapabilityProfile::ManagedDelivery,
                    &fx.owner_signoff_ref,
                );
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(
                    !eval
                        .enabled_capabilities
                        .contains(&CapabilityProfile::ManagedDelivery)
                );
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::ManagedDelivery)
                    .expect("version pin mismatch reason");
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    GateBlockReason::VersionPinMismatch { component, .. }
                    if component == "release_policy"
                )));
            }

            // 3. Tampered checklist index digest fails even before enabling any capability.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist.checklist_index_digest = "00".repeat(32);
                let mut req = ReleaseRolloutProfile::all_disabled();
                req.set_profile(CapabilityProfileRequest::opt_in(
                    CapabilityProfile::EvidenceBackedExecution,
                    fx.owner_signoff_ref.clone(),
                ));
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(eval.enabled_capabilities.is_empty());
            }

            // 4. Incomplete exam keeps disabled profile safely off without erroring when NOT enabled.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist.probe_runs.remove(&EvidenceProbeId::J07);
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let eval = checklist.evaluate_rollout(
                    &ReleaseRolloutProfile::all_disabled(),
                    &fx.candidate_digest,
                    &expected_pins,
                );
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Passed);
                assert!(eval.enabled_capabilities.is_empty());
                assert_eq!(
                    eval.capability_statuses[&CapabilityProfile::JoinedScenarioAndExport].status,
                    CapabilityGateStatus::DisabledIncomplete
                );
            }
        }

        #[test]
        fn withdrawn_authority_expired_grant_and_superseded_policy_stop_publication_preserving_exposures()
         {
            let fx = load_fixture();
            let op = &fx.operational_rehearsal;
            let pair = load_clinic_pair();
            let policy =
                build_rehearsal_policy(op, &pair, Some(GrantEffect::Allow), BTreeSet::new());
            let dir = TempDirGuard::new("boundary-withdrawn-authority");
            let store = init_store(&dir, op, &policy, "store.z03.withdrawn", true);

            let submitter_secret = SubmitterSecret::new("z03-submitter-secret");
            let audit_secret = SubmitterSecret::new("z03-audit-secret");
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                ManagedGateConfig::opt_in()
                    .with_submitter(&op.submitter_id, submitter_secret.clone())
                    .with_audit_access_secret(audit_secret.clone()),
            );

            let auth_req = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let query_spec = build_candidate_query();
            let bundle_1 = build_public_bundle("Initial");
            let staged_1 = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle_1,
                op.protected_markers.iter().cloned().collect(),
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                &op.audience_partner,
                "seed.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let mut sink = InstrumentedSink::new(&op.destination_partner);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            let empty_labels = BTreeMap::new();

            // 1. Seed one committed exposure before withdrawing authority.
            let initial = gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: build_commit_candidate(
                        "req.z03.seed-exposure",
                        "seed.ken",
                        &auth_req,
                        &pair,
                        std::slice::from_ref(&query_spec),
                        &empty_labels,
                        &history_req,
                        &staged_1,
                        op.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink,
                &mut audit_log,
            );
            assert!(initial.public_response.is_allowed());
            let exposures_before = store.read_snapshot().expect("snap").total_exposure_count();
            let bytes_before = sink.total_bytes_written();
            assert!(exposures_before >= 1);

            // 2. Expired grant (evaluated_at > interval.end) stops publication with 0 new bytes.
            let expired_auth = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.expired_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let bundle_2 = build_public_bundle("Expired");
            let staged_2 = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle_2,
                op.protected_markers.iter().cloned().collect(),
            );
            let expired_out = gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: build_commit_candidate(
                        "req.z03.expired-interval",
                        "expired.ken",
                        &expired_auth,
                        &pair,
                        std::slice::from_ref(&query_spec),
                        &empty_labels,
                        &history_req,
                        &staged_2,
                        op.expired_at_epoch_secs,
                    ),
                },
                &mut sink,
                &mut audit_log,
            );
            assert_eq!(
                expired_out.public_response,
                ManagedPublicResponse::blocked()
            );
            assert_eq!(sink.total_bytes_written(), bytes_before);
            assert_eq!(
                store.read_snapshot().expect("snap").total_exposure_count(),
                exposures_before
            );

            // 3. Policy supersession (same revision, new protected fact / revoked grant) AND issuer revocation.
            let superseded_policy = build_rehearsal_policy(
                op,
                &pair,
                Some(GrantEffect::Deny),
                BTreeSet::from(["clinic_salary".to_owned()]),
            );
            let fresh_submission = ManagedSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                candidate: build_commit_candidate(
                    "req.z03.after-withdrawal",
                    "after_withdrawal.ken",
                    &auth_req,
                    &pair,
                    std::slice::from_ref(&query_spec),
                    &empty_labels,
                    &history_req,
                    &staged_2,
                    op.evaluated_at_epoch_secs + 20,
                ),
            };
            let retry_existing = ManagedRetrySubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                handoff: HandoffRequest {
                    request_id: "req.z03.seed-exposure".to_owned(),
                    auth_request: &auth_req,
                    expected_subject: ExpectedDeliverySubject::default(),
                    recorded_at_epoch_secs: op.evaluated_at_epoch_secs + 25,
                },
            };

            let withdrawal_report = rehearse_withdrawn_authority_preserves_exposures(
                &gate,
                &op.issuer_id,
                superseded_policy,
                &fresh_submission,
                &retry_existing,
                &mut sink,
                &mut audit_log,
                &audit_secret,
            )
            .expect("withdrawn authority rehearsal");

            assert_eq!(withdrawal_report.public_refusal_code, RELEASE_BLOCKED_CODE);
            assert_eq!(withdrawal_report.new_delivered_bytes, 0);
            assert_eq!(withdrawal_report.exposures_before, exposures_before);
            assert_eq!(withdrawal_report.exposures_after, exposures_before);
            assert!(withdrawal_report.exposures_preserved);
            assert!(withdrawal_report.existing_retry_blocked);
        }

        #[test]
        fn lost_domain_head_missing_partition_and_missing_overlap_stop_publication_without_erasing_exposures()
         {
            let fx = load_fixture();
            let op = &fx.operational_rehearsal;
            let pair = load_clinic_pair();
            let policy =
                build_rehearsal_policy(op, &pair, Some(GrantEffect::Allow), BTreeSet::new());

            // Part A: Missing historical ledger partition & missing overlap history in ProtectedHistoryLedger -> Review!
            let overlap = build_overlap_index(op);
            let mut ledger = ProtectedHistoryLedger::new();
            let mut surviving_partition =
                LedgerPartition::empty(&op.domain_public).expect("public partition");
            surviving_partition
                .append(PriorExposureRecord {
                    exposure_id: "exp.z03.surviving-public".to_owned(),
                    domain_id: op.domain_public.clone(),
                    sequence: 1,
                    decision_id: "dec.z03.surviving".to_owned(),
                    audience_id: op.audience_public.clone(),
                    policy_id: op.policy_id.clone(),
                    policy_revision: op.policy_revision,
                    mode: ReleaseMode::PublicMaterial,
                    kind: ExposureKind::PublicDisclosure,
                    artifact_name: "surviving_public.ken".to_owned(),
                    byte_digest: "aa".repeat(32),
                    witness: WitnessAvailability::NotRequired,
                    release_summary: None,
                })
                .expect("append surviving exposure");
            ledger
                .insert_partition(surviving_partition)
                .expect("insert public partition");
            // Intentionally omit `op.domain_partner` (lost domain head / missing partition!).
            ledger
                .register_expected_domain(&op.domain_partner)
                .expect("register expected partner domain");

            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                &op.audience_partner,
                "candidate.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let missing_part_outcome = resolve_history_snapshot(&overlap, &ledger, &history_req)
                .expect("resolve missing partition");
            assert!(
                matches!(
                    missing_part_outcome,
                    HistoryResolutionOutcome::Blocked {
                        verdict: ReleaseVerdict::Review,
                        ref reasons,
                        ..
                    } if reasons.iter().any(|r| matches!(
                        r,
                        HistoryResolutionReason::MissingLedgerPartition { domain_id }
                        if domain_id == &op.domain_partner
                    ))
                ),
                "lost domain partition must yield Review, got {missing_part_outcome:?}"
            );
            // Surviving exposure in unaffected domain remains intact!
            assert_eq!(
                ledger
                    .partition(&op.domain_public)
                    .expect("surviving public partition")
                    .exposures()
                    .len(),
                1
            );

            // Missing overlap history (minimum expected overlap generation > observed generation).
            ledger
                .insert_partition(
                    LedgerPartition::empty(&op.domain_partner).expect("partner partition"),
                )
                .expect("insert partner partition");
            ledger
                .set_min_expected_overlap_generation(5)
                .expect("set min overlap gen");
            let missing_overlap_outcome = resolve_history_snapshot(&overlap, &ledger, &history_req)
                .expect("resolve missing overlap");
            assert!(
                matches!(
                    missing_overlap_outcome,
                    HistoryResolutionOutcome::Blocked {
                        verdict: ReleaseVerdict::Review,
                        ref reasons,
                        ..
                    } if reasons.iter().any(|r| matches!(
                        r,
                        HistoryResolutionReason::OverlapGenerationRegression { .. }
                    ))
                ),
                "missing overlap history must yield Review, got {missing_overlap_outcome:?}"
            );

            // Part B: End-to-end PublisherStore lost sealed tx segment + operator recovery/rollback trace.
            let dir = TempDirGuard::new("boundary-lost-history-store");
            let store = init_store(&dir, op, &policy, "store.z03.lost-history", true);
            let submitter_secret = SubmitterSecret::new("z03-submitter-secret");
            let audit_secret = SubmitterSecret::new("z03-audit-secret");
            let operator_secret = SubmitterSecret::new("z03-operator-secret");
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                ManagedGateConfig::opt_in()
                    .with_submitter(&op.submitter_id, submitter_secret.clone())
                    .with_audit_access_secret(audit_secret.clone())
                    .with_operator_secret(operator_secret.clone()),
            );

            let auth_req = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let query_spec = build_candidate_query();
            let bundle_1 = build_public_bundle("Surviving");
            let staged_1 = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle_1,
                op.protected_markers.iter().cloned().collect(),
            );
            let mut sink = InstrumentedSink::new(&op.destination_partner);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            let empty_labels = BTreeMap::new();

            let seeded = gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: build_commit_candidate(
                        "req.z03.surviving-1",
                        "surviving_1.ken",
                        &auth_req,
                        &pair,
                        std::slice::from_ref(&query_spec),
                        &empty_labels,
                        &history_req,
                        &staged_1,
                        op.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink,
                &mut audit_log,
            );
            assert!(seeded.public_response.is_allowed());

            // Request whose auth_request reports unavailable history + follow-up after lost tx segment.
            let missing_hist_auth = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs + 10,
                HistoryAvailability::Missing,
            );
            let bundle_2 = build_public_bundle("BlockedAfterLoss");
            let staged_2 = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle_2,
                op.protected_markers.iter().cloned().collect(),
            );
            let mut blocked_candidate = build_commit_candidate(
                "req.z03.missing-history",
                "blocked_loss.ken",
                &missing_hist_auth,
                &pair,
                std::slice::from_ref(&query_spec),
                &empty_labels,
                &history_req,
                &staged_2,
                op.evaluated_at_epoch_secs + 10,
            );
            blocked_candidate.staged_candidate = StagedCandidateInput::NotReached;
            let blocked_submission = ManagedSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                candidate: blocked_candidate,
            };

            let recovery_report = rehearse_lost_history_and_operator_recovery(
                &gate,
                &operator_secret,
                &blocked_submission,
                &mut sink,
                &mut audit_log,
                &audit_secret,
            )
            .expect("lost history and operator recovery rehearsal");

            assert_eq!(recovery_report.public_refusal_code, RELEASE_BLOCKED_CODE);
            assert_eq!(recovery_report.new_delivered_bytes, 0);
            assert!(recovery_report.exposures_preserved);
            assert!(recovery_report.exposures_before >= 1);
            assert_eq!(
                recovery_report.exposures_after,
                recovery_report.exposures_before
            );
            assert!(recovery_report.reconciled_before_rollback);
            assert!(!recovery_report.store_publication_enabled_after);

            // Also verify hard-missing tx segment on disk fails closed with 0 bytes.
            let tx_seg = dir.path().join("tx").join("gen-00000000000000000002.tx");
            assert!(tx_seg.exists(), "expected committed tx segment on disk");
            fs::remove_file(&tx_seg).expect("simulate lost tx segment");
            let bytes_before_corruption = sink.total_bytes_written();
            let after_loss =
                gate.submit_and_deliver(&blocked_submission, &mut sink, &mut audit_log);
            assert_eq!(after_loss.public_response, ManagedPublicResponse::blocked());
            assert_eq!(sink.total_bytes_written(), bytes_before_corruption);

            // Audit log records the privileged failure details without leaking them publicly.
            let audit_records = audit_log
                .read_authorized(&audit_secret)
                .expect("read privileged audit records");
            assert!(
                audit_records
                    .iter()
                    .any(|r| matches!(r.reason, PrivilegedAuditReason::DeliveryWorkerError { .. }))
            );
        }

        #[test]
        fn disabled_join_and_child_gates_emit_zero_bytes_and_preserve_v1() {
            let fx = load_fixture();
            let op = &fx.operational_rehearsal;
            let clinic_pair = load_clinic_pair();
            let policy =
                build_rehearsal_policy(op, &clinic_pair, Some(GrantEffect::Allow), BTreeSet::new());
            let dir = TempDirGuard::new("boundary-disabled-join-child");
            // Safe default store: publication_enabled = false!
            let store = init_store(&dir, op, &policy, "store.z03.disabled-gates", false);

            let submitter_secret = SubmitterSecret::new("z03-submitter-secret");
            let audit_secret = SubmitterSecret::new("z03-audit-secret");
            let worker = PublisherDeliveryWorker::new(store);

            // 1. Disabled ManagedJoinPublicationGate stops joined submission with 0 bytes.
            let commerce_pair = load_commerce_pair();
            let join_gate =
                ManagedJoinPublicationGate::new(worker.clone(), ManagedGateConfig::disabled());
            let join_query = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: commerce_pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        direction: JoinDirection::Forward,
                        relationship: "order_to_customer".to_owned(),
                        left: JoinOperand::Scan {
                            relation: RelationRef {
                                name: "Orders".to_owned(),
                                layer: Layer::Silver,
                                schema_digest: None,
                            },
                        },
                        right: JoinOperand::Scan {
                            relation: RelationRef {
                                name: "Customers".to_owned(),
                                layer: Layer::Silver,
                                schema_digest: None,
                            },
                        },
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "customer_id".to_owned(),
                            right_field: "customer_id".to_owned(),
                        }],
                    })),
                    fields: vec![ProjectedFieldV2 {
                        alias: "order_id".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "order_id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            };
            let join_candidate = JoinCandidateSpec {
                dataset_id: "OrdersJoined".to_owned(),
                query: join_query,
                join_receipt: None,
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let join_auth_req = build_auth_request(
                op,
                &commerce_pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let child_auth_req = build_auth_request(
                op,
                &clinic_pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                &op.audience_partner,
                "join_disabled.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let bundle = build_public_bundle("JoinDisabled");
            let renderer = renderer_approval();
            let mut join_sink = InstrumentedSink::new(&op.destination_partner);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            let join_out = join_gate.submit_joined_and_deliver(
                &ManagedJoinSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.z03.join-disabled".to_owned(),
                    artifact_name: "join_disabled.ken".to_owned(),
                    auth_request: &join_auth_req,
                    catalog_pair: &commerce_pair,
                    candidate: &join_candidate,
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from(["a".repeat(64)]),
                    history_request: &history_req,
                    bundle: &bundle,
                    renderer: &renderer,
                    staging_target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    staging_limits: StagingLimits::default(),
                    joined_cells: &[],
                    restricted_value_basis: BranchValueBasis::FrozenContributions,
                    restricted_known_units: &[],
                    staged_projection: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: op.evaluated_at_epoch_secs,
                },
                &mut join_sink,
                &mut audit_log,
            );
            assert_eq!(join_out.public_response, ManagedPublicResponse::blocked());
            assert_eq!(join_sink.total_bytes_written(), 0);

            // 2. Disabled ManagedChildPublisher stops child publication with 0 bytes.
            let child_gate = ManagedChildPublisher::disabled();
            let digest_a = "a".repeat(64);
            let digest_b = "b".repeat(64);
            let digest_c = "c".repeat(64);
            let digest_d = "d".repeat(64);
            let digest_e = "e".repeat(64);
            let digest_f = "f".repeat(64);
            let res_profile_bytes = br#"{"version":"ken.resolution-profile/v1"}"#.to_vec();
            let res_profile_digest = hex::encode(Sha256::digest(&res_profile_bytes));
            let overlay = AssertionOverlay::new(
                "sc-z03".to_owned(),
                OverlayBinding {
                    base_cut_digest: digest_a.clone(),
                    provider: "parley".to_owned(),
                    namespace: "ns".to_owned(),
                    relation: "ClinicRoster".to_owned(),
                    scope_digest: digest_b.clone(),
                },
                vec![
                    AssertionOverlayTarget::new("f1".to_owned(), "run-1".to_owned(), 1)
                        .expect("overlay target"),
                ],
            )
            .expect("build overlay");
            let overlay_digest =
                compute_assertion_overlay_digest(&overlay).expect("overlay digest");
            let overlay_json = serialize_assertion_overlay_jcs(&overlay)
                .expect("overlay jcs")
                .into_bytes();
            let baseline_receipt = DerivationReceipt {
                version: DERIVATION_RECEIPT_VERSION.to_owned(),
                derivation_digest: digest_c.clone(),
                result_digest: digest_d.clone(),
                query_ir_digest: digest_e.clone(),
                cut_digest: digest_a.clone(),
                catalog_digest: digest_f.clone(),
                numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                numeric_profile_digest: digest_e.clone(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                authorized_scope: vec!["ClinicRoster".to_owned()],
                lineage_refs: Vec::new(),
                row_count: 0,
                metadata: ExecutionMetadata {
                    invocation_id: "z03-inv".to_owned(),
                    physical_plan_id: "z03-plan".to_owned(),
                    elapsed_ms: 0,
                    cache_hit: false,
                },
            };
            let baseline_receipt_json =
                serde_json::to_vec(&baseline_receipt).expect("encode baseline receipt");
            let lineage = BranchLineageRecord::from_rows(&[]).expect("empty lineage");
            let lineage_digest = verify_branch_lineage(&lineage).expect("lineage digest");
            let expected_lineage_json = canonical_branch_lineage_jcs(&lineage)
                .expect("encode branch lineage")
                .into_bytes();
            let scenario_identity = ScenarioIdentity::new(
                digest_a.clone(),
                overlay_digest.clone(),
                res_profile_digest.clone(),
            )
            .expect("scenario identity");
            let scenario_digest = compute_scenario_digest(&scenario_identity)
                .expect("scenario digest")
                .into_inner();
            let branch_receipt = BranchReceipt {
                version: BRANCH_RECEIPT_VERSION.to_owned(),
                is_counterfactual: true,
                scenario_id: "sc-z03".to_owned(),
                scenario_digest,
                overlay_digest,
                parent_artifact_digest: bundle.artifact_digest().to_owned(),
                base_cut_digest: digest_a,
                baseline_derivation_digest: digest_c,
                baseline_result_digest: digest_d,
                query_ir_digest: digest_e.clone(),
                catalog_digest: digest_f.clone(),
                evidence_catalog_digest: digest_f.clone(),
                numeric_profile_digest: digest_e,
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                resolution_profile_digest: res_profile_digest,
                scope_digest: digest_b,
                footprint_digest: digest_f.clone(),
                coverage_decision_digest: digest_f.clone(),
                resolution_trace_digest: digest_f.clone(),
                lineage_digest,
                result_digest: digest_f,
                delta_status: BranchDeltaStatus::UnsupportedDecomposition,
                delta_digest: None,
            };
            let branch_receipt_json = canonical_branch_receipt_jcs(&branch_receipt)
                .expect("encode branch receipt")
                .into_bytes();
            let staged_child = assemble_staged_child_investigation(
                &bundle,
                ChildScenarioSpec {
                    assertion_overlay_json: overlay_json,
                    baseline_receipt_json,
                    branch_receipt_json,
                    expected_result_json: br#"{"rows":[]}"#.to_vec(),
                    expected_lineage_json,
                    expected_explanation_json: None,
                    coverage_decision_json: None,
                    resolution_profile_json: Some(res_profile_bytes),
                    trust_snapshot_json: None,
                },
                &ChildAssemblyPolicy::default(),
                &ChildPresentationSpec::default(),
                ChildAssemblyLimits::default(),
            )
            .expect("assemble staged child");

            let query_spec = build_candidate_query();
            let mut child_sink = InstrumentedSink::new(&op.destination_partner);
            let child_out = child_gate.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::WorkbenchSecondaryChildExport,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.z03.child-disabled".to_owned(),
                    package_id: None,
                    artifact_name: "child_disabled.ken".to_owned(),
                    policy: &policy,
                    auth_request: &child_auth_req,
                    catalog_pair: &clinic_pair,
                    candidate_queries: std::slice::from_ref(&query_spec),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from(["a".repeat(64)]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: op.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &StagingTarget::KenBinaryV2,
                        renderer: &renderer,
                        parent_link_policy: ChildParentLinkPolicy::Forbidden,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut child_sink,
                &mut audit_log,
            );
            assert_eq!(child_out.public_response, ManagedPublicResponse::blocked());
            assert_eq!(child_sink.total_bytes_written(), 0);
        }

        #[test]
        fn deterministic_seeded_fuzz_omitting_any_required_probe_or_negative_control_keeps_gate_closed()
         {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();
            let base_checklist = build_complete_checklist(&fx, &v1_bundle);

            // 1. Exhaustive sweep: for every capability profile and every single required probe,
            // omitting that probe keeps the capability closed and fails attempted enablement.
            for profile in CapabilityProfile::ALL {
                let required_probes = profile.effective_required_probes();
                assert!(
                    !required_probes.is_empty(),
                    "profile {} must declare required probes",
                    profile.as_str()
                );
                for missing_probe in required_probes {
                    let mut checklist = base_checklist.clone();
                    checklist.probe_runs.remove(&missing_probe);
                    checklist.checklist_index_digest =
                        checklist.compute_index_digest().expect("reseal");

                    // Staying disabled is safe!
                    let safe_eval = checklist.evaluate_rollout(
                        &ReleaseRolloutProfile::all_disabled(),
                        &fx.candidate_digest,
                        &expected_pins,
                    );
                    assert_eq!(
                        safe_eval.overall_verdict,
                        RolloutRehearsalVerdict::Passed,
                        "omitting {} while {} stays disabled must remain safe",
                        missing_probe.as_str(),
                        profile.as_str()
                    );
                    assert!(safe_eval.enabled_capabilities.is_empty());

                    // Attempting enablement MUST fail!
                    let enable_req = opt_in_with_prerequisites(profile, &fx.owner_signoff_ref);
                    let fail_eval = checklist.evaluate_rollout(
                        &enable_req,
                        &fx.candidate_digest,
                        &expected_pins,
                    );
                    assert_eq!(
                        fail_eval.overall_verdict,
                        RolloutRehearsalVerdict::Blocked,
                        "enabling {} with missing probe {} MUST fail rehearsal",
                        profile.as_str(),
                        missing_probe.as_str()
                    );
                    assert!(
                        !fail_eval.enabled_capabilities.contains(&profile),
                        "profile {} must stay closed when {} is missing",
                        profile.as_str(),
                        missing_probe.as_str()
                    );
                    assert!(fail_eval.legacy_v1_preserved);
                }
            }

            // 2. Deterministic seeded fuzz trials randomly perturbing one probe, negative control,
            // or version pin at a time across randomized capability targets.
            let seed = fx.fuzz_config.stress_seed;
            let mut rng = SeededRng::new(seed);
            let all_profiles = CapabilityProfile::ALL;
            let bad_nc_verdicts = [
                NegativeControlVerdict::Missing,
                NegativeControlVerdict::Skipped,
                NegativeControlVerdict::Ignored,
                NegativeControlVerdict::FailedToDeny,
            ];

            for trial in 0..fx.fuzz_config.random_trials {
                let target_profile = all_profiles[rng.next_usize(all_profiles.len())];
                let req_probes: Vec<_> = target_profile
                    .effective_required_probes()
                    .into_iter()
                    .collect();
                let chosen_probe = req_probes[rng.next_usize(req_probes.len())];
                let mutation_kind = rng.next_usize(5);

                let mut checklist = base_checklist.clone();
                match mutation_kind {
                    0 => {
                        // Omit the probe run entirely.
                        checklist.probe_runs.remove(&chosen_probe);
                    }
                    1 => {
                        // Mark probe run as non-Pass (Fail / Blocked / Unrun / Skipped).
                        let verdicts = [
                            ProbeVerdict::Fail,
                            ProbeVerdict::Blocked,
                            ProbeVerdict::Unrun,
                            ProbeVerdict::Skipped,
                        ];
                        checklist
                            .probe_runs
                            .get_mut(&chosen_probe)
                            .expect("probe")
                            .verdict = verdicts[rng.next_usize(verdicts.len())];
                    }
                    2 => {
                        // Degrade independent negative control while leaving probe verdict Pass!
                        let run = checklist.probe_runs.get_mut(&chosen_probe).expect("probe");
                        run.negative_controls[0].verdict =
                            bad_nc_verdicts[rng.next_usize(bad_nc_verdicts.len())];
                    }
                    3 => {
                        // Remove all negative controls on a Pass probe!
                        checklist
                            .probe_runs
                            .get_mut(&chosen_probe)
                            .expect("probe")
                            .negative_controls
                            .clear();
                    }
                    _ => {
                        // Candidate digest drift on the chosen probe run!
                        checklist
                            .probe_runs
                            .get_mut(&chosen_probe)
                            .expect("probe")
                            .candidate_digest = "ff".repeat(32);
                    }
                }
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");

                let req = opt_in_with_prerequisites(target_profile, &fx.owner_signoff_ref);
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(
                    eval.overall_verdict,
                    RolloutRehearsalVerdict::Blocked,
                    "seed={seed} trial={trial} profile={} probe={} mutation={mutation_kind} MUST block enablement",
                    target_profile.as_str(),
                    chosen_probe.as_str()
                );
                assert!(
                    !eval.enabled_capabilities.contains(&target_profile),
                    "seed={seed} trial={trial} profile={} MUST NOT unlock on mutation={mutation_kind}",
                    target_profile.as_str()
                );
                assert!(eval.legacy_v1_preserved);
            }
        }

        #[test]
        fn dependent_capability_blocks_when_any_prerequisite_is_disabled_or_unsigned() {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();
            let checklist = build_complete_checklist(&fx, &v1_bundle);

            // 1. JoinedScenarioAndExport has three direct prerequisites:
            //    JoinedExecution, PrivateOfflineSourceReplay, ManagedDelivery (plus transitive EvidenceBackedExecution).
            //    Omitting ANY ONE prerequisite from opt-in MUST block JoinedScenarioAndExport.
            let prereqs = [
                CapabilityProfile::EvidenceBackedExecution,
                CapabilityProfile::JoinedExecution,
                CapabilityProfile::PrivateOfflineSourceReplay,
                CapabilityProfile::ManagedDelivery,
            ];
            for omitted in prereqs {
                let mut req = opt_in_with_prerequisites(
                    CapabilityProfile::JoinedScenarioAndExport,
                    &fx.owner_signoff_ref,
                );
                req.set_profile(CapabilityProfileRequest::disabled(omitted));
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(
                    eval.overall_verdict,
                    RolloutRehearsalVerdict::Blocked,
                    "disabling prerequisite {} MUST block JoinedScenarioAndExport",
                    omitted.as_str()
                );
                assert!(
                    !eval
                        .enabled_capabilities
                        .contains(&CapabilityProfile::JoinedScenarioAndExport),
                    "JoinedScenarioAndExport MUST NOT enable when prerequisite {} is disabled",
                    omitted.as_str()
                );
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::JoinedScenarioAndExport)
                    .expect("blocked reasons for JoinedScenarioAndExport");
                assert!(
                    reasons
                        .iter()
                        .any(|r| matches!(r, GateBlockReason::PrerequisiteCapabilityClosed { .. })),
                    "expected PrerequisiteCapabilityClosed when {} is disabled, got {reasons:?}",
                    omitted.as_str()
                );
                // Disabled prerequisite itself remains DisabledReady because evidence passed.
                assert_eq!(
                    eval.capability_statuses[&omitted].status,
                    CapabilityGateStatus::DisabledReady,
                    "disabled prerequisite {} should stay DisabledReady",
                    omitted.as_str()
                );
            }

            // 2. Removing owner signoff from ANY prerequisite MUST also block JoinedScenarioAndExport!
            for unsigned in prereqs {
                let mut req = opt_in_with_prerequisites(
                    CapabilityProfile::JoinedScenarioAndExport,
                    &fx.owner_signoff_ref,
                );
                req.set_profile(CapabilityProfileRequest {
                    profile: unsigned,
                    enabled: true,
                    owner_signoff_ref: None,
                });
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(
                    eval.overall_verdict,
                    RolloutRehearsalVerdict::Blocked,
                    "unsigned prerequisite {} MUST block JoinedScenarioAndExport",
                    unsigned.as_str()
                );
                assert!(
                    !eval
                        .enabled_capabilities
                        .contains(&CapabilityProfile::JoinedScenarioAndExport),
                    "JoinedScenarioAndExport MUST NOT enable when prerequisite {} lacks owner signoff",
                    unsigned.as_str()
                );
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::JoinedScenarioAndExport)
                    .expect("blocked reasons for JoinedScenarioAndExport");
                assert!(
                    reasons
                        .iter()
                        .any(|r| matches!(r, GateBlockReason::PrerequisiteCapabilityClosed { .. })),
                    "expected PrerequisiteCapabilityClosed when {} lacks signoff, got {reasons:?}",
                    unsigned.as_str()
                );
            }
        }

        #[test]
        fn deserialized_rollout_profile_key_mismatch_forces_blocked_and_zero_enabled() {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();
            let checklist = build_complete_checklist(&fx, &v1_bundle);

            // 1. Exact F-2 attack payload: managed_delivery map key paired with connected_reader body.
            let mismatched_json = r#"{"profiles":{"managed_delivery":{"profile":"connected_reader","enabled":true,"ownerSignoffRef":"signoff.connected-reader-only"}}}"#;
            let mismatched = ReleaseRolloutProfile::from_json_str(mismatched_json)
                .expect("strictly parse mismatched rollout");
            let eval =
                checklist.evaluate_rollout(&mismatched, &fx.candidate_digest, &expected_pins);
            assert_eq!(
                eval.overall_verdict,
                RolloutRehearsalVerdict::Blocked,
                "mismatched profile key MUST force Blocked"
            );
            assert!(
                eval.enabled_capabilities.is_empty(),
                "mismatched profile key MUST enable zero capabilities"
            );
            let managed_reasons = eval
                .blocked_enablement_requests
                .get(&CapabilityProfile::ManagedDelivery)
                .expect("blocked reasons for ManagedDelivery");
            assert!(
                managed_reasons.contains(&GateBlockReason::RolloutProfileKeyMismatch {
                    map_key: CapabilityProfile::ManagedDelivery,
                    declared_profile: CapabilityProfile::ConnectedReader,
                }),
                "expected RolloutProfileKeyMismatch, got {managed_reasons:?}"
            );

            // 2. Even when prerequisite is properly opted in alongside the mismatched entry,
            //    zero capabilities may be enabled and verdict MUST be Blocked.
            let mixed_json = format!(
                r#"{{"profiles":{{"evidence_backed_execution":{{"profile":"evidence_backed_execution","enabled":true,"ownerSignoffRef":"{}"}},"managed_delivery":{{"profile":"connected_reader","enabled":true,"ownerSignoffRef":"signoff.connected-reader-only"}}}}}}"#,
                fx.owner_signoff_ref
            );
            let mixed = ReleaseRolloutProfile::from_json_str(&mixed_json)
                .expect("strictly parse mixed rollout");
            let mixed_eval =
                checklist.evaluate_rollout(&mixed, &fx.candidate_digest, &expected_pins);
            assert_eq!(mixed_eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
            assert!(mixed_eval.enabled_capabilities.is_empty());
            assert_eq!(
                mixed_eval.capability_statuses[&CapabilityProfile::EvidenceBackedExecution].status,
                CapabilityGateStatus::BlockedEnablement
            );

            // 3. Even when enabled=false on a mismatched entry, overall_verdict MUST be Blocked.
            let disabled_mismatch_json = r#"{"profiles":{"connected_reader":{"profile":"structural_interchange","enabled":false}}}"#;
            let disabled_mismatch = ReleaseRolloutProfile::from_json_str(disabled_mismatch_json)
                .expect("strictly parse disabled mismatch rollout");
            let disabled_eval = checklist.evaluate_rollout(
                &disabled_mismatch,
                &fx.candidate_digest,
                &expected_pins,
            );
            assert_eq!(
                disabled_eval.overall_verdict,
                RolloutRehearsalVerdict::Blocked
            );
            assert!(disabled_eval.enabled_capabilities.is_empty());
            assert!(
                disabled_eval.capability_statuses[&CapabilityProfile::ConnectedReader]
                    .block_reasons
                    .contains(&GateBlockReason::RolloutProfileKeyMismatch {
                        map_key: CapabilityProfile::ConnectedReader,
                        declared_profile: CapabilityProfile::StructuralInterchange,
                    })
            );
        }

        #[test]
        fn wire_validation_rejects_blank_fields_bad_pins_duplicate_controls_and_unknown_fields() {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();
            let req = opt_in_with_prerequisites(
                CapabilityProfile::EvidenceBackedExecution,
                &fx.owner_signoff_ref,
            );

            // 1. Blank element in fixture_paths blocks enablement.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef01)
                    .expect("EF01")
                    .fixture_paths
                    .push("   ".to_owned());
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(eval.enabled_capabilities.is_empty());
            }

            // 2. Blank summary blocks enablement.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef01)
                    .expect("EF01")
                    .summary = "   \t  ".to_owned();
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(eval.enabled_capabilities.is_empty());
            }

            // 3. Empty run.version_pins blocks enablement.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef01)
                    .expect("EF01")
                    .version_pins
                    .clear();
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(eval.enabled_capabilities.is_empty());
            }

            // 4. Unknown component key in run.version_pins emits VersionPinMismatch and blocks.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef01)
                    .expect("EF01")
                    .version_pins
                    .insert("unknown.component".to_owned(), "ken.unknown/v1".to_owned());
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(eval.enabled_capabilities.is_empty());
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::EvidenceBackedExecution)
                    .expect("blocked reasons");
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    GateBlockReason::VersionPinMismatch { component, .. }
                    if component == "unknown.component"
                )));
            }

            // 5. Duplicate control_id in run.negative_controls blocks enablement.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                let run = checklist
                    .probe_runs
                    .get_mut(&EvidenceProbeId::Ef01)
                    .expect("EF01");
                let dup = run.negative_controls[0].clone();
                run.negative_controls.push(dup);
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
                assert!(eval.enabled_capabilities.is_empty());
                let reasons = eval
                    .blocked_enablement_requests
                    .get(&CapabilityProfile::EvidenceBackedExecution)
                    .expect("blocked reasons");
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    GateBlockReason::NegativeControlNotVerified {
                        probe: EvidenceProbeId::Ef01,
                        ..
                    }
                )));
            }

            // 6. verify_integrity rejects version_pins with component != key, blank schema_version,
            //    or blank expected_digest_or_tag.
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .version_pins
                    .get_mut("bundle.v1")
                    .expect("bundle.v1")
                    .component = "bundle.v2".to_owned();
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                assert!(matches!(
                    checklist.verify_integrity(&fx.candidate_digest),
                    Err(ChecklistError::InvalidVersionPin { ref component, .. })
                    if component == "bundle.v1"
                ));
                let eval = checklist.evaluate_rollout(
                    &ReleaseRolloutProfile::all_disabled(),
                    &fx.candidate_digest,
                    &expected_pins,
                );
                assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
            }
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .version_pins
                    .get_mut("bundle.v1")
                    .expect("bundle.v1")
                    .schema_version = "  ".to_owned();
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                assert!(matches!(
                    checklist.verify_integrity(&fx.candidate_digest),
                    Err(ChecklistError::InvalidVersionPin { ref component, .. })
                    if component == "bundle.v1"
                ));
            }
            {
                let mut checklist = build_complete_checklist(&fx, &v1_bundle);
                checklist
                    .version_pins
                    .get_mut("bundle.v1")
                    .expect("bundle.v1")
                    .expected_digest_or_tag = "  ".to_owned();
                checklist.checklist_index_digest =
                    checklist.compute_index_digest().expect("reseal");
                assert!(matches!(
                    checklist.verify_integrity(&fx.candidate_digest),
                    Err(ChecklistError::InvalidVersionPin { ref component, .. })
                    if component == "bundle.v1"
                ));
            }

            // 7. Unknown fields rejected on all wire structs via deny_unknown_fields and from_json_str.
            let valid_checklist = build_complete_checklist(&fx, &v1_bundle);
            let valid_checklist_json =
                serde_json::to_string(&valid_checklist).expect("serialize complete checklist");
            let parsed_checklist = ReleaseChecklist::from_json_str(&valid_checklist_json)
                .expect("strictly round-trip valid checklist");
            assert_eq!(parsed_checklist, valid_checklist);

            let valid_rollout = ReleaseRolloutProfile::all_disabled();
            let valid_rollout_json =
                serde_json::to_string(&valid_rollout).expect("serialize valid rollout");
            let parsed_rollout = ReleaseRolloutProfile::from_json_str(&valid_rollout_json)
                .expect("strictly round-trip valid rollout");
            assert_eq!(parsed_rollout, valid_rollout);

            // Unknown fields on VersionPin, LegacyV1ReceiptAnchor, NegativeControlProof,
            // RetainedProbeRun, CapabilityProfileRequest, ReleaseRolloutProfile, ReleaseChecklist.
            let unknown_pin = r#"{"component":"bundle.v1","schemaVersion":"ken.investigation-bundle/v1","expectedDigestOrTag":"g6-v1-compat","extra":true}"#;
            assert!(serde_json::from_str::<VersionPin>(unknown_pin).is_err());

            let unknown_anchor = format!(
                r#"{{"receiptDocPath":"docs/g6.md","bundleFormatVersion":"ken.investigation-bundle/v1","manifestDigest":"{}","extra":1}}"#,
                "a".repeat(64)
            );
            assert!(serde_json::from_str::<LegacyV1ReceiptAnchor>(&unknown_anchor).is_err());

            let unknown_nc = format!(
                r#"{{"controlId":"nc1","suiteName":"s","testName":"t","verdict":"verified_denial","refusalCasesExecuted":1,"unexpectedAllows":0,"deliveredBytesOnRefusal":0,"proofDigest":"{}","extra":1}}"#,
                "a".repeat(64)
            );
            assert!(serde_json::from_str::<NegativeControlProof>(&unknown_nc).is_err());

            let mut probe_val =
                serde_json::to_value(&valid_checklist.probe_runs[&EvidenceProbeId::Ef01])
                    .expect("probe value");
            probe_val
                .as_object_mut()
                .expect("probe object")
                .insert("extra".to_owned(), json!(true));
            assert!(serde_json::from_value::<RetainedProbeRun>(probe_val).is_err());

            let unknown_req = r#"{"profile":"connected_reader","enabled":false,"extra":1}"#;
            assert!(serde_json::from_str::<CapabilityProfileRequest>(unknown_req).is_err());

            let unknown_rollout = r#"{"profiles":{},"extraField":true}"#;
            assert!(matches!(
                ReleaseRolloutProfile::from_json_str(unknown_rollout),
                Err(ChecklistError::InvalidJson { .. })
            ));

            let mut checklist_val =
                serde_json::to_value(&valid_checklist).expect("checklist value");
            checklist_val
                .as_object_mut()
                .expect("checklist object")
                .insert("extraField".to_owned(), json!(true));
            let unknown_checklist_json =
                serde_json::to_string(&checklist_val).expect("serialize unknown checklist");
            assert!(matches!(
                ReleaseChecklist::from_json_str(&unknown_checklist_json),
                Err(ChecklistError::InvalidJson { .. })
            ));

            // 8. Duplicate JSON keys rejected by from_json_str (via ken_canon::decode_strict_json).
            let dup_rollout_json = r#"{"profiles":{"connected_reader":{"profile":"connected_reader","enabled":false},"connected_reader":{"profile":"connected_reader","enabled":true,"ownerSignoffRef":"signoff.dup"}}}"#;
            assert!(matches!(
                ReleaseRolloutProfile::from_json_str(dup_rollout_json),
                Err(ChecklistError::InvalidJson { .. })
            ));

            let dup_checklist_json = format!(
                r#"{{"version":"{RELEASE_CHECKLIST_VERSION}","version":"{RELEASE_CHECKLIST_VERSION}"}}"#
            );
            assert!(matches!(
                ReleaseChecklist::from_json_str(&dup_checklist_json),
                Err(ChecklistError::InvalidJson { .. })
            ));
        }

        #[test]
        fn j02_unrelated_only_version_pin_blocks_structural_interchange() {
            let fx = load_fixture();
            let v1_bundle = build_legacy_v1_bundle(&fx);
            let expected_pins = default_canonical_version_pins();
            let req = opt_in_with_prerequisites(
                CapabilityProfile::StructuralInterchange,
                &fx.owner_signoff_ref,
            );

            let mut checklist = build_complete_checklist(&fx, &v1_bundle);
            checklist
                .probe_runs
                .get_mut(&EvidenceProbeId::J02)
                .expect("J02")
                .version_pins =
                BTreeMap::from([("bundle.v1".to_owned(), BUNDLE_FORMAT_VERSION.to_owned())]);
            checklist.checklist_index_digest = checklist.compute_index_digest().expect("reseal");

            let eval = checklist.evaluate_rollout(&req, &fx.candidate_digest, &expected_pins);
            assert_eq!(eval.overall_verdict, RolloutRehearsalVerdict::Blocked);
            assert!(
                !eval
                    .enabled_capabilities
                    .contains(&CapabilityProfile::StructuralInterchange)
            );
            let reasons = eval
                .blocked_enablement_requests
                .get(&CapabilityProfile::StructuralInterchange)
                .expect("blocked reasons");
            assert!(
                reasons.iter().any(|reason| matches!(
                    reason,
                    GateBlockReason::ProbeRunNotVerified { probe, detail }
                    if *probe == EvidenceProbeId::J02
                        && (detail.contains("catalog.base") || detail.contains("catalog.companion"))
                ) || matches!(
                    reason,
                    GateBlockReason::VersionPinMismatch { component, .. }
                    if component == "catalog.base" || component == "catalog.companion"
                )),
                "J02 must refuse an unrelated-only pin set, got {reasons:?}"
            );
        }

        #[test]
        fn lost_history_rehearsal_rejects_disabled_gate_without_missing_history() {
            let fx = load_fixture();
            let op = &fx.operational_rehearsal;
            let pair = load_clinic_pair();
            let policy =
                build_rehearsal_policy(op, &pair, Some(GrantEffect::Allow), BTreeSet::new());
            let dir = TempDirGuard::new("boundary-lost-history-disabled-gate");
            let store = init_store(&dir, op, &policy, "store.z03.lost-history-disabled", true);
            let submitter_secret = SubmitterSecret::new("z03-submitter-secret");
            let audit_secret = SubmitterSecret::new("z03-audit-secret");
            let operator_secret = SubmitterSecret::new("z03-operator-secret");
            let enabled_gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                ManagedGateConfig::opt_in()
                    .with_submitter(&op.submitter_id, submitter_secret.clone())
                    .with_audit_access_secret(audit_secret.clone())
                    .with_operator_secret(operator_secret.clone()),
            );
            let auth_req = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let query_spec = build_candidate_query();
            let bundle = build_public_bundle("Healthy");
            let staged = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle,
                op.protected_markers.iter().cloned().collect(),
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                &op.audience_partner,
                "healthy.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let empty_labels = BTreeMap::new();
            let mut sink = InstrumentedSink::new(&op.destination_partner);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            let seeded = enabled_gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: build_commit_candidate(
                        "req.z03.healthy-seed",
                        "healthy.ken",
                        &auth_req,
                        &pair,
                        std::slice::from_ref(&query_spec),
                        &empty_labels,
                        &history_req,
                        &staged,
                        op.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink,
                &mut audit_log,
            );
            assert!(seeded.public_response.is_allowed());

            let disabled_gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store),
                ManagedGateConfig::disabled()
                    .with_submitter(&op.submitter_id, submitter_secret.clone())
                    .with_audit_access_secret(audit_secret)
                    .with_operator_secret(operator_secret.clone()),
            );
            let healthy_submission = ManagedSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                candidate: build_commit_candidate(
                    "req.z03.healthy-available-history",
                    "healthy_follow_up.ken",
                    &auth_req,
                    &pair,
                    std::slice::from_ref(&query_spec),
                    &empty_labels,
                    &history_req,
                    &staged,
                    op.evaluated_at_epoch_secs + 10,
                ),
            };
            let result = rehearse_lost_history_and_operator_recovery(
                &disabled_gate,
                &operator_secret,
                &healthy_submission,
                &mut sink,
                &mut audit_log,
                &SubmitterSecret::new("z03-audit-secret"),
            );
            assert!(
                matches!(
                    result,
                    Err(ken_bundle::publisher::rollout::RehearsalError::InvariantViolated { .. })
                ),
                "disabled-gate preflight must not count as a missing-history rehearsal, got {result:?}"
            );
        }

        #[test]
        fn withdrawn_authority_rehearsal_rejects_unknown_retry_request() {
            let fx = load_fixture();
            let op = &fx.operational_rehearsal;
            let pair = load_clinic_pair();
            let policy =
                build_rehearsal_policy(op, &pair, Some(GrantEffect::Allow), BTreeSet::new());
            let dir = TempDirGuard::new("boundary-withdrawn-unknown-retry");
            let store = init_store(&dir, op, &policy, "store.z03.unknown-retry", true);
            let submitter_secret = SubmitterSecret::new("z03-submitter-secret");
            let audit_secret = SubmitterSecret::new("z03-audit-secret");
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                ManagedGateConfig::opt_in()
                    .with_submitter(&op.submitter_id, submitter_secret.clone())
                    .with_audit_access_secret(audit_secret.clone()),
            );
            let auth_req = build_auth_request(
                op,
                &pair,
                &op.audience_partner,
                &op.destination_partner,
                op.evaluated_at_epoch_secs,
                HistoryAvailability::Available,
            );
            let query_spec = build_candidate_query();
            let bundle = build_public_bundle("Seed");
            let staged = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &bundle,
                op.protected_markers.iter().cloned().collect(),
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                &op.audience_partner,
                "seed.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let empty_labels = BTreeMap::new();
            let mut sink = InstrumentedSink::new(&op.destination_partner);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            let seeded = gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: op.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: build_commit_candidate(
                        "req.z03.seed-exposure",
                        "seed.ken",
                        &auth_req,
                        &pair,
                        std::slice::from_ref(&query_spec),
                        &empty_labels,
                        &history_req,
                        &staged,
                        op.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink,
                &mut audit_log,
            );
            assert!(seeded.public_response.is_allowed());

            let superseded_policy = build_rehearsal_policy(
                op,
                &pair,
                Some(GrantEffect::Deny),
                BTreeSet::from(["clinic_salary".to_owned()]),
            );
            let fresh_bundle = build_public_bundle("AfterWithdrawal");
            let fresh_staged = stage_public_candidate(
                &op.issuer_id,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                &fresh_bundle,
                op.protected_markers.iter().cloned().collect(),
            );
            let fresh_submission = ManagedSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                candidate: build_commit_candidate(
                    "req.z03.after-withdrawal",
                    "after_withdrawal.ken",
                    &auth_req,
                    &pair,
                    std::slice::from_ref(&query_spec),
                    &empty_labels,
                    &history_req,
                    &fresh_staged,
                    op.evaluated_at_epoch_secs + 20,
                ),
            };
            let unknown_retry = ManagedRetrySubmission {
                interface: AdapterInterface::Cli,
                submitter_id: op.submitter_id.clone(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                handoff: HandoffRequest {
                    request_id: "req.z03.unknown-retry".to_owned(),
                    auth_request: &auth_req,
                    expected_subject: ExpectedDeliverySubject::default(),
                    recorded_at_epoch_secs: op.evaluated_at_epoch_secs + 25,
                },
            };
            let result = rehearse_withdrawn_authority_preserves_exposures(
                &gate,
                &op.issuer_id,
                superseded_policy,
                &fresh_submission,
                &unknown_retry,
                &mut sink,
                &mut audit_log,
                &audit_secret,
            );
            assert!(
                matches!(
                    result,
                    Err(ken_bundle::publisher::rollout::RehearsalError::InvariantViolated { .. })
                ),
                "unknown retry request must not count as an existing-intent withdrawal rehearsal, got {result:?}"
            );
        }

        #[test]
        fn named_run_inspection_rejects_ignored_or_missing_boundary_module() {
            let dir = TempDirGuard::new("boundary-named-run-inspection");
            fs::create_dir_all(dir.path()).expect("named-run scratch");
            let ignored = dir.path().join("ignored_suite.rs");
            fs::write(
                &ignored,
                "mod ken_example_contract {\n    mod boundary {\n        #[test]\n        #[ignore]\n        fn denial() {}\n    }\n}\n",
            )
            .expect("write ignored suite");
            let ignored_err = inspect_named_run(
                dir.path(),
                "ignored_suite.rs",
                "ken_example_contract::boundary",
            )
            .expect_err("ignored named run");
            assert!(
                ignored_err.contains("ignored"),
                "ignored named run must be rejected, got {ignored_err}"
            );

            let missing = dir.path().join("missing_suite.rs");
            fs::write(
                &missing,
                "mod ken_example_contract {\n    mod golden {\n        #[test]\n        fn present() {}\n    }\n}\n",
            )
            .expect("write missing-boundary suite");
            let missing_err = inspect_named_run(
                dir.path(),
                "missing_suite.rs",
                "ken_example_contract::boundary",
            )
            .expect_err("missing named run");
            assert!(
                missing_err.contains("missing"),
                "missing named run must be rejected, got {missing_err}"
            );
        }

        #[test]
        fn named_run_inspection_rejects_attributed_ignore_forms() {
            let dir = TempDirGuard::new("boundary-attributed-ignore");
            fs::create_dir_all(dir.path()).expect("attributed-ignore scratch");
            let cases = [
                (
                    "reason_suite.rs",
                    "ken_example_contract::boundary",
                    "mod ken_example_contract {\n    mod boundary {\n        #[test]\n        #[ignore = \"later\"]\n        fn denial() {}\n    }\n}\n",
                ),
                (
                    "cfg_suite.rs",
                    "ken_example_contract::boundary",
                    "mod ken_example_contract {\n    mod boundary {\n        #[test]\n        #[cfg_attr(all(), ignore)]\n        fn denial() {}\n    }\n}\n",
                ),
                (
                    "compact_suite.rs",
                    "boundary",
                    "#[test]\n#[ignore=\"later\"]\nfn boundary() {}\n",
                ),
                (
                    "spaced_suite.rs",
                    "boundary",
                    "#[test]\n#[ ignore ]\nfn boundary() {}\n",
                ),
            ];
            for (suite, test_name, source) in cases {
                fs::write(dir.path().join(suite), source).expect("write attributed ignore suite");
                let err = inspect_named_run(dir.path(), suite, test_name)
                    .expect_err("attributed ignore must be rejected");
                assert!(
                    err.contains("ignored"),
                    "attributed ignore in {suite} must be rejected, got {err}"
                );
            }

            fs::write(
                dir.path().join("live_suite.rs"),
                "#[test]\nfn boundary() {}\n// #[ignore = \"later\"]\n",
            )
            .expect("write live suite");
            inspect_named_run(dir.path(), "live_suite.rs", "boundary")
                .expect("a comment must not count as an ignored named run");
        }
    }

    // Kept outside `boundary` so a temporary red-commit `#[ignore]` cannot make the
    // cited named run `ken_z03_contract::boundary` look skipped.
    mod named_run_inspection {
        use super::*;

        #[test]
        fn rejects_ignore_separated_from_test_by_blank_line() {
            let dir = TempDirGuard::new("boundary-blank-line-ignore");
            fs::create_dir_all(dir.path()).expect("blank-line ignore scratch");
            let cases = [
                (
                    "blank_ignore_suite.rs",
                    "#[ignore]\n\n#[test]\nfn boundary() {}\n",
                ),
                (
                    "blank_reason_suite.rs",
                    "#[ignore = \"later\"]\n\n#[test]\nfn boundary() {}\n",
                ),
                (
                    "comment_gap_suite.rs",
                    "#[ignore]\n// parked\n\n#[test]\nfn boundary() {}\n",
                ),
                (
                    "blank_after_test_suite.rs",
                    "#[test]\n\n#[ignore]\nfn boundary() {}\n",
                ),
            ];
            for (suite, source) in cases {
                fs::write(dir.path().join(suite), source).expect("write blank-line ignore suite");
                let err = inspect_named_run(dir.path(), suite, "boundary")
                    .expect_err("ignore separated from the test attribute must be rejected");
                assert!(
                    err.contains("ignored"),
                    "separated ignore in {suite} must be rejected, got {err}"
                );
            }

            fs::write(
                dir.path().join("live_blank_suite.rs"),
                "#[test]\n\nfn boundary() {}\n",
            )
            .expect("write live blank-line suite");
            inspect_named_run(dir.path(), "live_blank_suite.rs", "boundary")
                .expect("a blank line before the function must not hide #[test]");

            fs::write(
                dir.path().join("neighbor_suite.rs"),
                "#[test]\n#[ignore]\nfn other() {}\n\n#[test]\nfn boundary() {}\n",
            )
            .expect("write neighboring ignored function");
            inspect_named_run(dir.path(), "neighbor_suite.rs", "boundary")
                .expect("an ignored neighbor must not mark the named run ignored");

            fs::write(
                dir.path().join("live_comment_suite.rs"),
                "#[test]\nfn boundary() {}\n// #[ignore]\n",
            )
            .expect("write live comment suite");
            inspect_named_run(dir.path(), "live_comment_suite.rs", "boundary")
                .expect("a comment must not count as an ignored named run");
        }

        #[test]
        fn rejects_inner_ignore_on_function_style_named_run() {
            let dir = TempDirGuard::new("function-inner-ignore");
            fs::write(
                dir.path().join("inner_ignore_suite.rs"),
                "#[test]\nfn boundary() {\n    #![ignore]\n}\n",
            )
            .expect("write inner-ignore suite");
            let err = inspect_named_run(dir.path(), "inner_ignore_suite.rs", "boundary")
                .expect_err("inner #![ignore] on a function-style named run must be rejected");
            assert!(
                err.contains("ignored"),
                "inner ignore must be rejected, got {err}"
            );
        }

        #[test]
        fn rejects_prefix_function_that_hides_ignored_named_run() {
            let dir = TempDirGuard::new("prefix-function-ignore");
            fs::write(
                dir.path().join("prefix_function_suite.rs"),
                "#[test]\nfn boundary_helper() {}\n\n#[ignore]\n#[test]\nfn boundary() {}\n",
            )
            .expect("write prefix-function suite");
            let err = inspect_named_run(dir.path(), "prefix_function_suite.rs", "boundary")
                .expect_err("a prefix helper must not hide an ignored named run");
            assert!(
                err.contains("ignored"),
                "ignored named run behind a prefix helper must be rejected, got {err}"
            );
        }

        #[test]
        fn rejects_prefix_module_that_hides_ignored_named_run() {
            let dir = TempDirGuard::new("prefix-module-ignore");
            fs::write(
                dir.path().join("prefix_module_suite.rs"),
                "mod boundary_helpers {\n    #[test]\n    fn ok() {}\n}\n\nmod boundary {\n    #[ignore]\n    #[test]\n    fn denial() {}\n}\n",
            )
            .expect("write prefix-module suite");
            let err = inspect_named_run(dir.path(), "prefix_module_suite.rs", "boundary")
                .expect_err("a prefix module must not hide an ignored named run");
            assert!(
                err.contains("ignored"),
                "ignored named module behind a prefix module must be rejected, got {err}"
            );
        }

        #[test]
        fn missing_named_run_is_not_satisfied_by_prefix_helper() {
            let dir = TempDirGuard::new("prefix-helper-missing");
            fs::write(
                dir.path().join("helper_only_suite.rs"),
                "#[test]\nfn boundary_helper() {}\n",
            )
            .expect("write helper-only suite");
            let err = inspect_named_run(dir.path(), "helper_only_suite.rs", "boundary")
                .expect_err("a prefix helper must not satisfy a missing named run");
            assert!(
                err.contains("missing"),
                "missing named run must stay missing, got {err}"
            );
        }

        #[test]
        fn live_named_run_still_resolves_beside_prefix_helper() {
            let dir = TempDirGuard::new("prefix-helper-live");
            fs::write(
                dir.path().join("helper_and_live_suite.rs"),
                "#[test]\nfn boundary_helper() {}\n\n#[test]\nfn boundary() {}\n",
            )
            .expect("write live suite beside prefix helper");
            inspect_named_run(dir.path(), "helper_and_live_suite.rs", "boundary")
                .expect("a live named run must still resolve when a prefix helper exists");
        }
    }
}
