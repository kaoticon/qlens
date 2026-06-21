// Breadcrumb: crates/qlens-qlg/src/check/tests.rs — Unit tests for unified QLG validation and witness rules.
//! Unit tests for `qlens_qlg::check` submodules and `ConfigurationDisposition::Unused`.

use std::collections::BTreeMap;
use std::str::FromStr;

use qlens_core::{
    ApiCallInventory, ApiCallRecord, ApiCallRole, ComponentId, ComponentRole, ConfigId,
    ConfigurationAnchorKind, ConfigurationDisposition, ConfigurationRecord, DetailValue, Digest,
    IdInput, Origin, Position, Range, Reachability, RepoPath, SiteId, SubjectKind,
};

use crate::inventory::{inventory, InventoryView};
use crate::model::{
    Component, DocKind, DocUrn, Document, Facts, FormatVersion, Header, Judgments, KbRef, Scope,
    Site, Stats, Subject, Timestamp, ToolInfo,
};

use super::witness::{
    check_detail_hygiene_typed, is_forbidden_witness_key, push_stage_number_error,
    push_stage_order_error, CALLER_WITNESS_DETAIL_SCHEMA_PATH, STAGE_ORDER_SCHEMA_PATH,
};
use super::{is_canonical_document, validate, validate_document};

/// Builds a minimal valid QLG `scan` document containing one configuration record.
fn sample_scan_with_disposition(disposition: ConfigurationDisposition) -> Document {
    let mut comp_in = IdInput::new();
    comp_in.with_field_str("app");
    let comp_id = ComponentId::derive(&comp_in);

    let mut site_in = IdInput::new();
    site_in.with_field_str("example.py:1");
    let site_id = SiteId::derive(&site_in);

    let component = Component {
        id: comp_id,
        purl: None,
        name: "app".to_owned(),
        version: None,
        role: ComponentRole::Application,
        scope: None,
        direct: None,
        crypto_class: None,
        pq_capability: None,
        summary_source: None,
        algorithm_selection: None,
        extra: BTreeMap::new(),
    };

    let cfg = ConfigurationRecord::new(&site_id, 0, disposition, vec![site_id]);
    assert_eq!(cfg.anchor_kind, ConfigurationAnchorKind::Call);
    assert_eq!(cfg.id, ConfigId::derive_from_parts(&site_id, 0, None));

    let site = Site {
        id: site_id,
        component: comp_id,
        file: RepoPath::new("example.py").expect("valid repo path"),
        range: Range {
            start: Position { line: 1, column: 1 },
            end: Position {
                line: 1,
                column: 10,
            },
        },
        bytes: None,
        symbol: Some("setup".to_owned()),
        origin: Origin::FirstParty,
        excerpt: None,
        excerpt_highlight: None,
        snippet_hash: None,
        api_call: Some(ApiCallRecord::resolved(
            ApiCallRole::Factory,
            "example.setup",
            Reachability::Unknown,
        )),
        configurations: vec![cfg],
        extra: BTreeMap::new(),
    };

    Document {
        header: Header {
            qlg: FormatVersion::V1_0,
            kind: DocKind::Scan,
            id: DocUrn::from_parts(DocKind::Scan, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
                .expect("valid scan URN"),
            created: Timestamp::new("2026-06-19T18:00:00Z").expect("valid timestamp"),
            tool: ToolInfo {
                name: "qlens".to_owned(),
                version: "0.1.0".to_owned(),
                kb: KbRef {
                    version: "0.1.0".to_owned(),
                    digest: Digest::sha256_of(b"kb"),
                    provenance: None,
                    extra: BTreeMap::new(),
                },
                policies: Vec::new(),
                config_digest: None,
                paths_redacted: None,
                extra: BTreeMap::new(),
            },
            subject: Subject {
                kind: SubjectKind::Directory,
                name: "sample".to_owned(),
                vcs: None,
                image: None,
                parts: Vec::new(),
                root_digest: Digest::sha256_of(b"subject"),
                extra: BTreeMap::new(),
            },
            scope: Some(Scope {
                languages: vec!["python".to_owned()],
                tiers_used: Vec::new(),
                include: Vec::new(),
                exclude: Vec::new(),
                analyzers: Vec::new(),
                budget_hits: None,
                api_call_inventory: Some(ApiCallInventory::complete(1, 0, 1)),
                extra: BTreeMap::new(),
            }),
            facts_ref: None,
        },
        base: None,
        head: None,
        facts: Facts {
            components: vec![component],
            assets: Vec::new(),
            sites: vec![site],
            flows: Vec::new(),
            evidence: Vec::new(),
            usages: Vec::new(),
        },
        judgments: Judgments::default(),
        comparable: None,
        incomparability_reasons: Vec::new(),
        metrics_delta: None,
        annotations: Vec::new(),
        changes: Vec::new(),
        diagnostics: Vec::new(),
        stats: Stats::default(),
        extensions: BTreeMap::new(),
    }
}

/// Verifies typed detail hygiene reports forbidden keys and overflowing unsigned integers.
#[test]
fn typed_detail_hygiene_reports_forbidden_keys_and_large_uints() {
    assert!(is_forbidden_witness_key("usage"));
    assert!(is_forbidden_witness_key("usage_id"));
    assert!(is_forbidden_witness_key("owner_usage_id"));
    assert!(!is_forbidden_witness_key("callee"));

    let mut detail = BTreeMap::new();
    detail.insert("usage_id".to_owned(), DetailValue::Null);
    detail.insert("overflow".to_owned(), DetailValue::Uint(u64::MAX));
    detail.insert(
        "nested".to_owned(),
        DetailValue::Array(vec![DetailValue::Int(42)]),
    );
    let mut errors = Vec::new();
    check_detail_hygiene_typed("/evidence/0/detail", &detail, &mut errors);
    assert_eq!(errors.len(), 2);
    assert!(errors
        .iter()
        .all(|e| e.schema_path == CALLER_WITNESS_DETAIL_SCHEMA_PATH));
    assert_eq!(errors[0].instance_path, "/evidence/0/detail/overflow");
    assert_eq!(errors[1].instance_path, "/evidence/0/detail/usage_id");
}

/// Verifies remediation series stage helpers emit the canonical pointers and messages.
#[test]
fn series_stage_helpers_emit_expected_pointers_and_messages() {
    let mut errors = Vec::new();
    push_stage_number_error(
        "/remediations/0/series/stages/1/stage".to_owned(),
        &mut errors,
    );
    push_stage_order_error(
        "/remediations/0/series/stages/1/kind".to_owned(),
        "dual_read",
        &mut errors,
    );
    assert_eq!(errors.len(), 2);
    assert_eq!(errors[0].schema_path, STAGE_ORDER_SCHEMA_PATH);
    assert_eq!(
        errors[0].message,
        "series stage numbers must be strictly increasing"
    );
    assert_eq!(errors[1].schema_path, STAGE_ORDER_SCHEMA_PATH);
    assert!(errors[1].message.contains("dual_read"));
}

/// Verifies `ConfigurationDisposition::Unused` wire representation, parsing, Display, and serde.
#[test]
fn unused_disposition_round_trips_through_wire_helpers_and_serde() {
    let disposition = ConfigurationDisposition::Unused;
    assert_eq!(disposition.as_str(), "unused");
    assert_eq!(disposition.to_string(), "unused");
    assert_eq!(
        ConfigurationDisposition::from_str("unused").expect("parse unused"),
        ConfigurationDisposition::Unused
    );
    assert!(ConfigurationDisposition::ALL.contains(&ConfigurationDisposition::Unused));

    let json = serde_json::to_string(&disposition).expect("serialize Unused");
    assert_eq!(json, "\"unused\"");
    let decoded: ConfigurationDisposition =
        serde_json::from_str(&json).expect("deserialize Unused");
    assert_eq!(decoded, ConfigurationDisposition::Unused);
}

/// Verifies canonicalization, direct validation, raw JSON validation, and inventory projection
/// accept and preserve `ConfigurationDisposition::Unused`.
#[test]
fn validate_document_schema_and_inventory_accept_unused_disposition() {
    let doc = sample_scan_with_disposition(ConfigurationDisposition::Unused);
    assert!(is_canonical_document(&doc));

    let fast_report = validate_document(&doc);
    assert!(
        fast_report.is_valid(),
        "unexpected validate_document errors: {fast_report:?}"
    );

    let json = serde_json::to_value(&doc).expect("serialize document");
    assert_eq!(
        json["sites"][0]["configurations"][0]["disposition"].as_str(),
        Some("unused")
    );
    let schema_report = validate(&json);
    assert!(
        schema_report.is_valid(),
        "unexpected JSON Schema errors: {schema_report:?}"
    );

    let ops = inventory(&doc, InventoryView::Operations).expect("operations inventory");
    assert_eq!(ops.configurations.len(), 1);
    assert_eq!(
        ops.configurations[0].configuration.disposition,
        ConfigurationDisposition::Unused
    );

    let calls = inventory(&doc, InventoryView::Calls).expect("calls inventory");
    assert_eq!(calls.calls.len(), 1);
    assert_eq!(calls.calls[0].configurations.len(), 1);
    assert_eq!(
        calls.calls[0].configurations[0].disposition,
        ConfigurationDisposition::Unused
    );
}
