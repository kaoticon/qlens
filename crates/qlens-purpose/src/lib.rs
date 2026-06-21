// Breadcrumb: crates/qlens-purpose/src/lib.rs — Local operation evidence, purpose selection and exposure.
//! Classify usages from their operations, loaded catalog and optional supporting evidence.

#![deny(missing_docs)]

use std::collections::BTreeMap;

use qlens_core::{
    ClassificationAlternative, Classified, Confidence, Exposure, Operation, ParamRole, Purpose,
    QuantumStatusKind, RandomnessTarget, UsageId,
};
use qlens_kb::{AlgorithmDef, Kb};
use qlens_qlg::Usage;

/// Calibrated local observation weights for scanner purpose classification over operations.
///
/// These weights express relative scanner confidence across generic operation kinds rather than
/// library-specific cryptographic API facts.
struct PurposeWeights {
    /// Direct key-establishment operations (wrap, unwrap, KEM, agreement, transport).
    key_establishment_op: f64,
    /// Password-hashing operations, credential-fed KDFs, and local CSPRNG calls.
    password_or_random: f64,
    /// General KDFs, certificate checks, protocol configs, local MACs, and key-establishment keys.
    contextual_operation: f64,
    /// Hashes whose quantum status is explicitly marked not applicable to security.
    non_security_hash: f64,
    /// Fallback confidence when no inspected evidence established a candidate purpose.
    unresolved: f64,
}

const PURPOSE_WEIGHTS: PurposeWeights = PurposeWeights {
    key_establishment_op: 0.95,
    password_or_random: 0.90,
    contextual_operation: 0.85,
    non_security_hash: 0.80,
    unresolved: 0.50,
};

/// Additional observations about the inputs and consumers of an operation.
///
/// No observation is required to classify an operation locally. When consumers
/// have been inspected, a MAC or random output needs evidence of its destination.
#[derive(Debug, Default)]
pub struct PurposeEvidence {
    weights: BTreeMap<Purpose, f64>,
    /// The operation receives credentials from a verified source.
    pub credential_input: bool,
    /// Destination of random output, if identified.
    pub randomness_target: Option<RandomnessTarget>,
}

impl PurposeEvidence {
    /// Retain the strongest observed weight for each supported candidate.
    pub fn record(&mut self, purpose: Purpose, weight: f64) {
        if purpose == Purpose::Unknown {
            return;
        }
        let entry = self.weights.entry(purpose).or_insert(0.0);
        if weight > *entry {
            *entry = weight;
        }
    }

    /// Whether any observations have established a candidate purpose.
    #[must_use]
    pub fn has_candidates(&self) -> bool {
        !self.weights.is_empty()
    }
}

/// Enrich a single local usage before inserting it into the fact graph.
/// Preserve an explicit purpose and avoid guessing how unresolved data is used.
pub fn infer_local(usage: &mut Usage, kb: &Kb) {
    let Some(algorithm) = usage.algorithm.known() else {
        (usage.exposure, usage.exposure_basis) = local_exposure(usage, kb);
        return;
    };
    let known_params: BTreeMap<String, qlens_core::ParamValue> = usage
        .params
        .iter()
        .filter_map(|(k, v)| v.known().map(|pv| (k.as_str().to_owned(), pv.clone())))
        .collect();
    usage.quantum = kb.quantum_status_with_params(algorithm, &known_params);
    usage.classical_bits = kb.classical_bits_with_params(algorithm, &known_params);
    if usage.purpose.value == Purpose::Unknown {
        usage.purpose = classify(usage, kb, None);
    }
    (usage.exposure, usage.exposure_basis) = local_exposure(usage, kb);
}

/// Rank the operation and any additional observations, preserving alternatives.
///
/// Pass `None` when only the operation was inspected. A single direct classification
/// inherits its observation confidence. With supporting evidence, calibrate the
/// strongest weight for each candidate after accounting for competing purposes.
#[must_use]
pub fn classify(usage: &Usage, kb: &Kb, evidence: Option<PurposeEvidence>) -> Classified<Purpose> {
    let local = evidence.is_none();
    let mut evidence = evidence.unwrap_or_default();
    let password_input = !local && (evidence.credential_input || is_password_kdf(usage, kb));
    if let Some((purpose, weight)) =
        operation_candidate(usage.operation, usage.quantum.status, password_input, local)
    {
        evidence.record(purpose, weight);
    }
    if !local
        && !evidence.has_candidates()
        && matches!(
            usage.operation,
            Operation::KeyGeneration | Operation::KeyLoad
        )
        && definition(usage, kb).is_some_and(is_key_establishment)
    {
        evidence.record(
            Purpose::KeyEstablishment,
            PURPOSE_WEIGHTS.contextual_operation,
        );
    }

    let mut candidates: Vec<_> = evidence.weights.into_iter().collect();
    candidates.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let Some((&(value, weight), alternatives)) = candidates.split_first() else {
        return if local {
            usage.purpose.clone()
        } else {
            Classified {
                value: Purpose::Unknown,
                confidence: purpose_confidence(PURPOSE_WEIGHTS.unresolved),
                target: None,
                alternatives: Vec::new(),
            }
        };
    };

    let total: f64 = candidates.iter().map(|(_, weight)| *weight).sum();
    let norm = if !alternatives.is_empty() && total > 0.0 {
        total
    } else {
        1.0
    };
    Classified {
        value,
        confidence: if local {
            usage.confidence
        } else {
            purpose_confidence(weight / norm)
        },
        target: if value == Purpose::Randomness {
            evidence.randomness_target
        } else {
            None
        },
        alternatives: alternatives
            .iter()
            .map(|&(value, weight)| ClassificationAlternative {
                value,
                confidence: purpose_confidence(weight / norm),
            })
            .collect(),
    }
}

fn operation_candidate(
    operation: Operation,
    status: QuantumStatusKind,
    password_input: bool,
    local: bool,
) -> Option<(Purpose, f64)> {
    match operation {
        Operation::KeyWrap
        | Operation::KeyUnwrap
        | Operation::Encapsulate
        | Operation::Decapsulate
        | Operation::KeyAgreement
        | Operation::KeyTransport => Some((
            Purpose::KeyEstablishment,
            PURPOSE_WEIGHTS.key_establishment_op,
        )),
        Operation::PasswordHash => {
            Some((Purpose::PasswordStorage, PURPOSE_WEIGHTS.password_or_random))
        }
        Operation::KeyDerivation if password_input => {
            Some((Purpose::PasswordStorage, PURPOSE_WEIGHTS.password_or_random))
        }
        Operation::KeyDerivation => {
            Some((Purpose::KeyDerivation, PURPOSE_WEIGHTS.contextual_operation))
        }
        Operation::CertificateValidation => Some((
            Purpose::Authentication,
            PURPOSE_WEIGHTS.contextual_operation,
        )),
        Operation::ProtocolConfig if !local => Some((
            Purpose::ConfidentialityInTransit,
            PURPOSE_WEIGHTS.contextual_operation,
        )),
        Operation::Hash if status == QuantumStatusKind::NotApplicable => {
            Some((Purpose::NonSecurity, PURPOSE_WEIGHTS.non_security_hash))
        }
        Operation::Mac | Operation::MacVerify if local => Some((
            Purpose::Authentication,
            PURPOSE_WEIGHTS.contextual_operation,
        )),
        Operation::Random if local => {
            Some((Purpose::Randomness, PURPOSE_WEIGHTS.password_or_random))
        }
        _ => None,
    }
}

fn purpose_confidence(raw: f64) -> Confidence {
    let calibrated = raw.clamp(0.0, 1.0);
    Confidence::new((calibrated as f32).clamp(0.0, 1.0)).expect("valid confidence")
}

fn definition<'a>(usage: &Usage, kb: &'a Kb) -> Option<&'a AlgorithmDef> {
    kb.algorithm(usage.algorithm.known()?.registry_id())
}

/// Identify password derivation from the input binding or the catalog's
/// password-hashing and password-based encryption capabilities.
#[doc(hidden)]
#[must_use]
pub fn is_password_kdf(usage: &Usage, kb: &Kb) -> bool {
    usage.operation == Operation::KeyDerivation
        && (usage
            .params
            .keys()
            .any(|param| param.as_str() == ParamRole::PASSWORD)
            || definition(usage, kb).is_some_and(|def| {
                def.operations.contains(&Operation::PasswordHash)
                    || (def.primitive == qlens_kb::Primitive::Kdf
                        && def.operations.contains(&Operation::Encrypt)
                        && def.operations.contains(&Operation::Decrypt))
            }))
}

fn is_key_establishment(def: &AlgorithmDef) -> bool {
    matches!(
        def.primitive,
        qlens_kb::Primitive::KeyAgree | qlens_kb::Primitive::Kem | qlens_kb::Primitive::Pke
    )
}

fn is_asymmetric_key_transport(def: &AlgorithmDef) -> bool {
    is_key_establishment(def)
        || (def.operations.contains(&Operation::Encrypt)
            && def.operations.iter().any(|op| {
                matches!(
                    op,
                    Operation::KeyTransport | Operation::KeyAgreement | Operation::Encapsulate
                )
            }))
}

/// Assess direct quantum exposure and the local usage IDs supporting that judgment.
#[must_use]
pub fn local_exposure(usage: &Usage, kb: &Kb) -> (Exposure, Vec<UsageId>) {
    let exposure = exposure_for(
        usage.operation,
        usage.purpose.value,
        usage.quantum.status,
        definition(usage, kb),
    );
    let basis = match exposure {
        Exposure::Hndl | Exposure::ForgeryFuture => vec![usage.id],
        Exposure::NotExposed | Exposure::Unknown => Vec::new(),
    };
    (exposure, basis)
}

/// Exposure of a broken usage, including the hypothetical failure of protection.
#[doc(hidden)]
#[must_use]
pub fn exposure_if_broken(usage: &Usage, kb: &Kb) -> Exposure {
    exposure_for(
        usage.operation,
        usage.purpose.value,
        QuantumStatusKind::ShorBroken,
        definition(usage, kb),
    )
}

/// Return whether `operation` is inherently non-Shor (digest, MAC, key
/// derivation, password hashing, or randomness generation).
///
/// Shor's algorithm does not directly break these operation categories, so an
/// unresolved algorithm on one of them carries no direct Shor exposure. When
/// the catalog resolves an algorithm and explicitly marks its quantum status
/// as [`QuantumStatusKind::Unknown`], that explicit catalog judgment is still
/// preserved as [`Exposure::Unknown`].
fn is_non_shor_operation(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::Hash
            | Operation::Mac
            | Operation::MacVerify
            | Operation::KeyDerivation
            | Operation::PasswordHash
            | Operation::Random
    )
}

fn exposure_for(
    operation: Operation,
    purpose: Purpose,
    status: QuantumStatusKind,
    algorithm: Option<&AlgorithmDef>,
) -> Exposure {
    if purpose == Purpose::NonSecurity {
        return Exposure::NotExposed;
    }
    match status {
        QuantumStatusKind::PqSafe
        | QuantumStatusKind::HybridPq
        | QuantumStatusKind::NotApplicable
        | QuantumStatusKind::GroverReduced => return Exposure::NotExposed,
        QuantumStatusKind::Unknown => {
            return if algorithm.is_none() && is_non_shor_operation(operation) {
                Exposure::NotExposed
            } else {
                Exposure::Unknown
            };
        }
        QuantumStatusKind::ShorBroken => {}
    }
    let authenticates = matches!(
        purpose,
        Purpose::Authentication | Purpose::Integrity | Purpose::CodeSigning
    );
    let protects_data = matches!(
        purpose,
        Purpose::KeyEstablishment
            | Purpose::ConfidentialityInTransit
            | Purpose::ConfidentialityAtRest
    );
    match operation {
        Operation::Sign | Operation::Verify | Operation::CertificateValidation => {
            Exposure::ForgeryFuture
        }
        Operation::KeyAgreement
        | Operation::KeyTransport
        | Operation::Encapsulate
        | Operation::Decapsulate
        | Operation::KeyWrap
        | Operation::KeyUnwrap
        | Operation::ProtocolConfig => Exposure::Hndl,
        Operation::Encrypt | Operation::Decrypt => {
            if protects_data || algorithm.is_some_and(is_asymmetric_key_transport) {
                Exposure::Hndl
            } else {
                Exposure::Unknown
            }
        }
        Operation::KeyGeneration | Operation::KeyLoad => {
            if algorithm.is_some_and(|def| def.primitive == qlens_kb::Primitive::Signature)
                || authenticates
            {
                Exposure::ForgeryFuture
            } else if algorithm.is_some_and(is_key_establishment) || protects_data {
                Exposure::Hndl
            } else {
                Exposure::Unknown
            }
        }
        _ if purpose == Purpose::KeyEstablishment => Exposure::Hndl,
        _ if authenticates => Exposure::ForgeryFuture,
        _ => Exposure::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_and_cipher_do_not_establish_data_context() {
        for operation in [Operation::Hash, Operation::Encrypt] {
            assert_eq!(
                operation_candidate(operation, QuantumStatusKind::GroverReduced, false, true),
                None
            );
        }
        assert_eq!(
            operation_candidate(
                Operation::Mac,
                QuantumStatusKind::GroverReduced,
                false,
                true
            ),
            Some((
                Purpose::Authentication,
                PURPOSE_WEIGHTS.contextual_operation,
            ))
        );
    }

    #[test]
    fn inspected_consumers_require_evidence_for_mac_and_randomness() {
        for operation in [Operation::Mac, Operation::MacVerify, Operation::Random] {
            assert_eq!(
                operation_candidate(operation, QuantumStatusKind::GroverReduced, false, false),
                None
            );
        }
        assert_eq!(
            operation_candidate(Operation::Random, QuantumStatusKind::Unknown, false, true),
            Some((Purpose::Randomness, PURPOSE_WEIGHTS.password_or_random))
        );
    }

    #[test]
    fn exposure_uses_both_operation_and_catalog_status() {
        assert_eq!(
            exposure_for(
                Operation::Verify,
                Purpose::Unknown,
                QuantumStatusKind::ShorBroken,
                None
            ),
            Exposure::ForgeryFuture
        );
        assert_eq!(
            exposure_for(
                Operation::KeyAgreement,
                Purpose::KeyEstablishment,
                QuantumStatusKind::ShorBroken,
                None
            ),
            Exposure::Hndl
        );
        assert_eq!(
            exposure_for(
                Operation::Verify,
                Purpose::Unknown,
                QuantumStatusKind::Unknown,
                None
            ),
            Exposure::Unknown
        );
    }

    #[test]
    fn unresolved_key_generation_and_non_security_usage_are_distinct() {
        assert_eq!(
            exposure_for(
                Operation::KeyGeneration,
                Purpose::Unknown,
                QuantumStatusKind::ShorBroken,
                None
            ),
            Exposure::Unknown
        );
        assert_eq!(
            exposure_for(
                Operation::Hash,
                Purpose::NonSecurity,
                QuantumStatusKind::Unknown,
                None
            ),
            Exposure::NotExposed
        );
    }

    #[test]
    fn unresolved_non_shor_operations_have_no_direct_exposure() {
        for operation in [
            Operation::Hash,
            Operation::Mac,
            Operation::MacVerify,
            Operation::KeyDerivation,
            Operation::PasswordHash,
            Operation::Random,
        ] {
            assert_eq!(
                exposure_for(
                    operation,
                    Purpose::Unknown,
                    QuantumStatusKind::Unknown,
                    None
                ),
                Exposure::NotExposed,
                "expected no direct Shor exposure for unresolved {operation:?}"
            );
            assert_eq!(
                exposure_for(
                    operation,
                    Purpose::Authentication,
                    QuantumStatusKind::Unknown,
                    None
                ),
                Exposure::NotExposed,
                "expected no direct Shor exposure for unresolved {operation:?} with auth purpose"
            );
        }

        for operation in [
            Operation::Encrypt,
            Operation::Decrypt,
            Operation::Sign,
            Operation::Verify,
            Operation::Encapsulate,
            Operation::Decapsulate,
            Operation::KeyAgreement,
            Operation::KeyTransport,
            Operation::KeyWrap,
            Operation::KeyUnwrap,
            Operation::KeyGeneration,
            Operation::ProtocolConfig,
            Operation::CertificateValidation,
            Operation::KeyLoad,
            Operation::Unknown,
        ] {
            assert_eq!(
                exposure_for(
                    operation,
                    Purpose::Unknown,
                    QuantumStatusKind::Unknown,
                    None
                ),
                Exposure::Unknown,
                "expected unknown exposure for unresolved {operation:?}"
            );
        }
    }

    #[test]
    fn infer_local_classifies_unresolved_non_shor_and_preserves_unresolved_asymmetric() {
        use std::num::NonZeroU32;

        use qlens_core::{
            Agility, AgilityBinding, ComponentId, Origin, Reachability, SiteId, Tier,
            UnresolvedReason, Value,
        };

        let make_usage = |operation: Operation| -> Usage {
            let component = ComponentId::derive_root("qlens-purpose-unit");
            let site = SiteId::derive_from_parts(&component, "lib.rs", Some("op"), &[1u8; 32], 1);
            let id = UsageId::derive_from_parts(&site, operation.as_str(), &[], None);
            Usage {
                id,
                operation,
                algorithm: Value::Unresolved {
                    reason: UnresolvedReason::UnsupportedConstruct,
                    candidates: Vec::new(),
                },
                params: BTreeMap::new(),
                key: None,
                purpose: Classified {
                    value: Purpose::Unknown,
                    confidence: Confidence::new(0.5).expect("conf"),
                    target: None,
                    alternatives: Vec::new(),
                },
                quantum: qlens_core::QuantumStatus {
                    status: QuantumStatusKind::Unknown,
                    effective_bits: None,
                    pq_assumptions: Vec::new(),
                },
                classical_bits: None,
                exposure: Exposure::Unknown,
                exposure_basis: Vec::new(),
                contingent: None,
                agility: Agility {
                    binding: AgilityBinding::Unknown,
                    blast_radius: NonZeroU32::new(1).expect("nz"),
                    migration_point: None,
                },
                transition_posture: None,
                negotiation_floor: None,
                stored_format: None,
                reachability: Reachability::Unknown,
                origin: Origin::FirstParty,
                implementation: qlens_core::Implementation::Library,
                library: None,
                site,
                call_sites: Vec::new(),
                via: Vec::new(),
                flows: Vec::new(),
                observations: Vec::new(),
                env_profile: None,
                condition: None,
                baseline: None,
                tier: Tier::Tier1,
                confidence: Confidence::new(0.5).expect("conf"),
                derivation: Vec::new(),
                evidence: Vec::new(),
                extra: BTreeMap::new(),
            }
        };

        let kb_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb");
        let kb = Kb::load_dir(&kb_dir).expect("load fixture KB");
        let mut hash_usage = make_usage(Operation::Hash);
        infer_local(&mut hash_usage, &kb);
        assert_eq!(hash_usage.exposure, Exposure::NotExposed);
        assert!(hash_usage.exposure_basis.is_empty());

        let mut sign_usage = make_usage(Operation::Sign);
        infer_local(&mut sign_usage, &kb);
        assert_eq!(sign_usage.exposure, Exposure::Unknown);
        assert!(sign_usage.exposure_basis.is_empty());
    }
}
