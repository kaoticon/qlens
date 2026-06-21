// Breadcrumb: crates/qlens-trust/tests/shake256_and_mu.rs — FIPS 202 CAVP SHAKE256, external-µ, and SemVer release trust checks.
//! Real-data verification for [`qlens_trust::shake256`] and [`compute_external_mu`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use qlens_trust::{compute_external_mu, shake256, CTX_RELEASE_V1};
use sha2::{Digest as _, Sha256};

fn data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

fn parse_env(path: &Path) -> BTreeMap<String, String> {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (k, v) = trimmed
            .split_once('=')
            .unwrap_or_else(|| panic!("invalid line in {}: {trimmed}", path.display()));
        out.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    out
}

#[test]
fn fips202_shake256_matches_nist_cavp_and_example_vectors() {
    let dir = data_dir();
    let env = parse_env(&dir.join("shake256_vectors.env"));
    let rsp_path = dir.join(&env["SHORT_MSG_FILE"]);
    let rsp_bytes =
        fs::read(&rsp_path).unwrap_or_else(|e| panic!("read {}: {e}", rsp_path.display()));
    let rsp_sha256 = HEXLOWER.encode(&Sha256::digest(&rsp_bytes));
    assert_eq!(
        rsp_sha256, env["SHORT_MSG_SHA256"],
        "NIST CAVP SHAKE256ShortMsg.rsp SHA-256 mismatch"
    );

    // Verify NIST FIPS 202 example vectors (`""`, `"abc"`, and 200 bytes of `0xa3`).
    assert_eq!(
        HEXLOWER.encode(&shake256::<64>(&[b""])),
        env["EXAMPLES_MSG0_HEX64"]
    );
    assert_eq!(
        HEXLOWER.encode(&shake256::<64>(&[b"abc"])),
        env["EXAMPLES_ABC_HEX64"]
    );
    let block_a3 = [0xa3u8; 200];
    assert_eq!(
        HEXLOWER.encode(&shake256::<64>(&[&block_a3])),
        env["EXAMPLES_MSG1600_HEX64"]
    );

    // Verify every byte-oriented vector in official NIST CAVP `SHAKE256ShortMsg.rsp`.
    let rsp_text = String::from_utf8(rsp_bytes).expect("UTF-8 CAVP file");
    let mut len_bits: Option<usize> = None;
    let mut msg_hex: Option<String> = None;
    let mut checked = 0usize;
    for raw in rsp_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some(val) = line.strip_prefix("Len = ") {
            len_bits = Some(val.parse().expect("Len bits"));
        } else if let Some(val) = line.strip_prefix("Msg = ") {
            msg_hex = Some(val.to_owned());
        } else if let Some(expected_hex) = line.strip_prefix("Output = ") {
            let bits = len_bits.take().expect("Len before Output");
            let hex = msg_hex.take().expect("Msg before Output");
            assert_eq!(bits % 8, 0);
            let byte_len = bits / 8;
            let decoded = HEXLOWER.decode(hex.as_bytes()).expect("hex Msg");
            let msg = &decoded[..byte_len];
            let actual = shake256::<32>(&[msg]);
            assert_eq!(
                HEXLOWER.encode(&actual),
                expected_hex,
                "CAVP SHAKE256ShortMsg vector failed at Len={bits}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 273, "expected all 273 NIST CAVP byte vectors");
}

#[test]
fn compute_external_mu_matches_fips204_internal_verification_path() {
    let seed = [0x42u8; 32];
    let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&seed);
    let pk_raw = pk.into_bytes();
    let spki = qlens_trust::encode_mldsa_spki(qlens_trust::PqAlgorithm::MlDsa87, &pk_raw)
        .expect("encode SPKI");

    let msg = b"qlens-trust external-mu cross-check payload";
    let ctx = CTX_RELEASE_V1.as_bytes();
    let sig = sk.try_sign(msg, ctx).expect("sign with fips204");

    let mu = compute_external_mu(&spki, ctx, msg).expect("compute_external_mu");
    let parsed_pk = ml_dsa_87::PublicKey::try_from_bytes(pk_raw).expect("parse raw pk");

    #[expect(
        deprecated,
        reason = "cross-checks compute_external_mu against fips204's deprecated verify_mu API"
    )]
    {
        assert!(
            parsed_pk.verify_mu(&mu, &sig),
            "fips204::verify_mu must accept external-mu computed for the same message and context"
        );
        let mut flipped = mu;
        flipped[0] ^= 0x01;
        assert!(
            !parsed_pk.verify_mu(&flipped, &sig),
            "fips204::verify_mu must reject modified external-mu"
        );
    }

    let oversized_ctx = [b'x'; 256];
    assert!(compute_external_mu(&spki, &oversized_ctx, msg).is_err());
}
