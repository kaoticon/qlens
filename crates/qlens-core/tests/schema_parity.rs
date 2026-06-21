// Breadcrumb: crates/qlens-core/tests/schema_parity.rs
//! Verify the core assumption grammar, ancestor hierarchy and JSON representation.

use qlens_core::PqAssumption;

#[test]
fn pq_assumption_roundtrip_and_ancestors() {
    let samples = [
        (
            "lattice.unstructured.lwe",
            ["lattice", "lattice.unstructured"],
        ),
        ("lattice.cyclotomic.mlwe", ["lattice", "lattice.cyclotomic"]),
        ("lattice.cyclotomic.msis", ["lattice", "lattice.cyclotomic"]),
        ("lattice.cyclotomic.ntru", ["lattice", "lattice.cyclotomic"]),
        (
            "lattice.cyclotomic.ntru-sis",
            ["lattice", "lattice.cyclotomic"],
        ),
        ("lattice.cyclotomic.rlwe", ["lattice", "lattice.cyclotomic"]),
        ("lattice.prime.ntru", ["lattice", "lattice.prime"]),
        ("code.quasi-cyclic.sd", ["code", "code.quasi-cyclic"]),
        ("code.quasi-cyclic.mdpc", ["code", "code.quasi-cyclic"]),
        ("code.goppa.sd", ["code", "code.goppa"]),
        ("hash.generic.spr", ["hash", "hash.generic"]),
    ];
    for (raw, expected_ancestors) in samples {
        let assumption = PqAssumption::parse(raw).expect("valid PqAssumption");
        assert_eq!(assumption.as_str(), raw);
        assert_eq!(assumption.ancestors(), expected_ancestors);
        let json = serde_json::to_string(&assumption).expect("serialize PqAssumption");
        assert_eq!(json, format!("\"{raw}\""));
        let decoded: PqAssumption = serde_json::from_str(&json).expect("deserialize PqAssumption");
        assert_eq!(decoded, assumption);
    }

    for invalid in [
        "",
        "lattice",
        "lattice.cyclotomic",
        "lattice.cyclotomic.mlwe.extra",
        "Lattice.cyclotomic.mlwe",
        "lattice..mlwe",
        "lattice.cyclo_tomic.mlwe",
    ] {
        assert!(
            PqAssumption::parse(invalid).is_err(),
            "accepted invalid PqAssumption `{invalid}`"
        );
    }
}
