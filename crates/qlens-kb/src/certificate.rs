// Breadcrumb: qlens-kb › X.509 subject public keys.
//! Subject-public-key identities shared by certificate artifacts and bounded source inputs.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use qlens_core::{Calg, CalgError, Oid, ParamRole, ParamValue};
use x509_parser::oid_registry::asn1_rs::FromDer;
use x509_parser::public_key::{PublicKey, RSAPublicKey};
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::model::SpkiEncoding;
use crate::Kb;

/// Public key and parameter evidence from a certificate's SubjectPublicKeyInfo.
pub struct CertificateSubjectKey {
    /// Canonical pure algorithm identity (`calg:<registry-id>[@<parameter-set>]`).
    pub algorithm: Calg,
    /// Parameters extracted from the SubjectPublicKeyInfo or OID metadata.
    pub params: BTreeMap<String, ParamValue>,
    /// Size of the modulus or curve field, in bits, when known.
    pub key_size: Option<NonZeroU32>,
    /// Canonical named curve, when available.
    pub curve: Option<String>,
    /// An explicit curve OID missing from the knowledge base.
    pub unknown_curve_oid: Option<String>,
}

impl Kb {
    /// Identifies the subject key and encoded parameters in exactly one complete DER certificate.
    ///
    /// Recognizes RSA, named-curve SEC1 keys and RFC 8410 key encodings.
    /// Other encodings, incomplete input and ambiguous inputs yield `None`.
    /// Issuer trust and signature verification are separate operations.
    #[must_use]
    pub fn certificate_subject_key(&self, der: &[u8]) -> Option<CertificateSubjectKey> {
        let (rest, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
        if !rest.is_empty() {
            return None;
        }
        let spki = certificate.public_key();
        let oid = Oid::new(spki.algorithm.algorithm.to_id_string()).ok()?;
        let resolved = self.resolve_oid(&oid)?;
        let details = self
            .subject_key_parameters(spki, &resolved.calg, resolved.params)
            .ok()?;
        if !self.supported_subject_key_encoding(spki, &details) {
            return None;
        }
        Some(details)
    }

    /// Identifies the subject key in exactly one complete DER certificate.
    ///
    /// Recognizes RSA, named-curve SEC1 keys and RFC 8410 key encodings.
    /// Other encodings, incomplete input and ambiguous inputs yield `None`.
    /// Issuer trust and signature verification are separate operations.
    #[must_use]
    pub fn certificate_subject_algorithm(&self, der: &[u8]) -> Option<Calg> {
        self.certificate_subject_key(der)
            .map(|details| details.algorithm)
    }

    /// Enriches an already resolved subject-key OID with its encoded key parameters.
    /// Artifact analyzers can supply their diagnostic fallback for an unknown OID.
    ///
    /// # Errors
    /// Returns an error for a noncanonical identity in the knowledge base.
    pub fn subject_key_parameters(
        &self,
        spki: &SubjectPublicKeyInfo<'_>,
        base_calg: &Calg,
        mut params: BTreeMap<String, ParamValue>,
    ) -> Result<CertificateSubjectKey, CalgError> {
        let mut key_size: Option<NonZeroU32> = None;
        let mut curve_id: Option<String> = None;

        let mut unknown_curve_oid = None;
        if let Some(alg_params) = &spki.algorithm.parameters {
            if let Ok(curve_oid) = alg_params.as_oid() {
                let curve_oid_str = curve_oid.to_id_string();
                if let Ok(parsed_oid) = Oid::new(&curve_oid_str) {
                    if let Some(curve) = self.curve_by_oid(&parsed_oid) {
                        curve_id = Some(curve.id.clone());
                        key_size = NonZeroU32::new(u32::from(curve.field_bits));
                        params.insert(
                            ParamRole::CURVE.to_owned(),
                            ParamValue::String(curve.id.clone()),
                        );
                    } else {
                        unknown_curve_oid = Some(curve_oid_str);
                    }
                }
            }
        }

        if key_size.is_none() {
            if self.is_rsa_spki(base_calg.registry_id()) {
                if let Ok((_, rsa)) = RSAPublicKey::from_der(&spki.subject_public_key.data) {
                    let bits = rsa_modulus_bits(rsa.modulus);
                    if bits > 0 {
                        key_size = NonZeroU32::new(bits);
                        params.insert("key_size".to_owned(), ParamValue::Int(i64::from(bits)));
                    }
                }
            } else if let Ok(parsed_pk) = spki.parsed() {
                let is_dsa = matches!(parsed_pk, PublicKey::DSA(_));
                let bits_usize = match parsed_pk {
                    PublicKey::EC(ec) => ec.key_size(),
                    PublicKey::DSA(y) => y.len() * 8,
                    PublicKey::RSA(rsa) => rsa_modulus_bits(rsa.modulus) as usize,
                    other => other.key_size(),
                };
                if let Ok(bits_u32) = u32::try_from(bits_usize) {
                    key_size = NonZeroU32::new(bits_u32);
                    if key_size.is_some() && is_dsa {
                        params.insert("key_size".to_owned(), ParamValue::Int(i64::from(bits_u32)));
                    }
                }
            }
        }

        if curve_id.is_none() {
            if let Some(curve_def) = self.curve(base_calg.registry_id()) {
                curve_id = Some(curve_def.id.clone());
                key_size = key_size.or_else(|| NonZeroU32::new(u32::from(curve_def.field_bits)));
            }
        }

        let algorithm = Calg::new(
            base_calg.registry_id(),
            base_calg.parameter_set().map(str::to_owned),
        )?;
        Ok(CertificateSubjectKey {
            algorithm,
            params,
            key_size,
            curve: curve_id,
            unknown_curve_oid,
        })
    }
    /// Returns whether `registry_id` declares RSA `SubjectPublicKeyInfo` encoding in the KB.
    fn is_rsa_spki(&self, registry_id: &str) -> bool {
        self.algorithm(registry_id)
            .and_then(|def| def.spki.as_ref())
            .is_some_and(|spec| spec.encoding == SpkiEncoding::Rsa)
    }

    /// Returns whether `spki` matches a supported KB-declared, SEC1 EC, or fixed raw public-key encoding.
    fn supported_subject_key_encoding(
        &self,
        spki: &SubjectPublicKeyInfo<'_>,
        details: &CertificateSubjectKey,
    ) -> bool {
        let bytes = spki.subject_public_key.data.as_ref();
        if bytes.is_empty() || spki.subject_public_key.unused_bits != 0 {
            return false;
        }
        let spki_spec = self
            .algorithm(details.algorithm.registry_id())
            .and_then(|def| def.spki.as_ref());
        if spki_spec.is_some_and(|spec| spec.encoding == SpkiEncoding::Rsa) {
            if details.curve.is_some() || details.unknown_curve_oid.is_some() {
                return false;
            }
            return RSAPublicKey::from_der(bytes).is_ok_and(|(rest, key)| {
                rest.is_empty()
                    && matches!(key.modulus.first(), Some(b) if b & 0x80 == 0)
                    && rsa_modulus_bits(key.modulus) != 0
                    && matches!(key.exponent.first(), Some(b) if b & 0x80 == 0)
                    && key.exponent.iter().any(|&b| b != 0)
            });
        }
        if matches!(spki.parsed(), Ok(PublicKey::EC(_))) {
            let Some(field_bits) = details.key_size.filter(|_| details.curve.is_some()) else {
                return false;
            };
            let width = field_bits.get().div_ceil(8) as usize;
            return match bytes {
                [2 | 3, point @ ..] => point.len() == width,
                [4, point @ ..] => point.len() == 2 * width,
                _ => false,
            };
        }
        if let Some(spec) = spki_spec.filter(|spec| spec.encoding == SpkiEncoding::RawFixed) {
            let params_ok = !spec.params_absent || spki.algorithm.parameters.is_none();
            let len_ok = spec
                .raw_key_bytes
                .is_some_and(|expected| bytes.len() == usize::from(expected));
            return params_ok && len_ok;
        }
        false
    }
}

/// Computes the bit length of a big-endian RSA modulus integer byte slice.
#[must_use]
pub fn rsa_modulus_bits(modulus: &[u8]) -> u32 {
    let mut trimmed = modulus;
    while trimmed.first() == Some(&0) && trimmed.len() > 1 {
        trimmed = &trimmed[1..];
    }
    let Some(&first) = trimmed.first() else {
        return 0;
    };
    if first == 0 {
        return 0;
    }
    let top_bits = 8u32.saturating_sub(first.leading_zeros());
    let rest_bytes = u32::try_from(trimmed.len().saturating_sub(1)).unwrap_or(0);
    rest_bytes.saturating_mul(8).saturating_add(top_bits)
}

#[cfg(test)]
mod modulus_tests {
    use super::rsa_modulus_bits;

    #[test]
    fn modulus_length_ignores_integer_sign_padding_and_unused_top_bits() {
        assert_eq!(rsa_modulus_bits(&[]), 0);
        assert_eq!(rsa_modulus_bits(&[0, 0]), 0);
        assert_eq!(rsa_modulus_bits(&[0, 0x80, 1]), 16);
        assert_eq!(rsa_modulus_bits(&[0x07, 0, 1]), 19);
    }
}
