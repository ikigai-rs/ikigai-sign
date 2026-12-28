//! The complete-work verify mode (ledger #5318): Decision 8, option (c), of the trust-set
//! design (`docs/design/trust-set.md` in `ikigai-rs/ikigai-runtime`).
//!
//! By default `urn:sign:verify` stops as soon as its answer is known: when the graph's
//! `sig:signer` is not the key given, when `sig:value` does not decode, when the key is of
//! another algorithm. A caller who can time it learns which of those happened, and a trust
//! check that answers every one of them with the same sentence still shows, in its time,
//! whether a signer id it was handed is one it knows.
//!
//! In this mode (`mode=complete`, or [`verify_complete`]) every verification of an algorithm
//! this module verifies makes **the same signature verification**: one for Ed25519, ES256 and
//! ML-DSA-65, two (one per half) for the hybrid. It does not return at the signer
//! pre-check; it always decodes `sig:value`; and when the key given cannot be used for the
//! graph's algorithm (it is absent, of another algorithm, unreadable or did not resolve), it
//! verifies against the **decoy** for the graph's own algorithm: the key at
//! [`decoy_iri`]`(template, algorithm)` when the caller gave a template, or else a fixed
//! stand-in key built in. A value that does not decode is replaced, for the math only, by a
//! stand-in signature of the right shape. Then it answers **exactly what the default
//! answers**, verdict or error: the math against a decoy or a stand-in decides nothing, it is
//! only done. A graph whose `sig:algorithm` this module does not verify gets no math in
//! either mode (there is no algorithm to do it with), and the same verdict.
//!
//! With no `key`, the math runs against the decoy, but the decoy never answers `valid`: a
//! verified decoy answers what a failed signature does. Under the endpoint, only a `valid`
//! verdict of the mode is cacheable. Ed25519's math runs even when `R` or the key fails
//! `verify_strict`'s order checks. Each key is parsed once, and an ML-DSA-65 or hybrid graph
//! expands exactly one ML-DSA-65 key in every case (about 36 to 46 us, more than the
//! verification's 31 us: measured numbers per algorithm are in the README).
//!
//! What it does not even out: the decoy is resolved only when the key cannot be used, and a
//! key of another algorithm is tried by more of the cheap Ed25519 and P-256 parsers, to name
//! it. See the README.

use crate::*;
use std::sync::OnceLock;

/// The value of `urn:sign:verify`'s `mode` argument that selects this mode.
pub const MODE_COMPLETE: &str = "complete";

/// The decoy key IRI for a signature-graph's `sig:algorithm`: the template followed by the
/// algorithm's lower-case name (`ed25519`, `es256`, `ml-dsa-65`, `ed25519+ml-dsa-65`).
/// `None` for an algorithm this module does not verify.
///
/// ```
/// assert_eq!(
///     ikigai_sign::decoy_iri("urn:iki:trust:decoy:algorithm:", "ES256").as_deref(),
///     Some("urn:iki:trust:decoy:algorithm:es256"),
/// );
/// assert_eq!(ikigai_sign::decoy_iri("urn:iki:trust:decoy:algorithm:", "Ed448"), None);
/// ```
pub fn decoy_iri(template: &str, algorithm: &str) -> Option<String> {
    segment(algorithm).map(|s| format!("{template}{s}"))
}

/// The decoy IRI's last segment for each algorithm this module verifies.
fn segment(algorithm: &str) -> Option<&'static str> {
    match algorithm {
        ALG_ED25519 => Some("ed25519"),
        ALG_ES256 => Some("es256"),
        ALG_ML_DSA_65 => Some("ml-dsa-65"),
        ALG_ED25519_ML_DSA_65 => Some("ed25519+ml-dsa-65"),
        _ => None,
    }
}

/// Whether this module verifies `algorithm`.
pub(crate) fn supported(algorithm: &str) -> bool {
    segment(algorithm).is_some()
}

/// Whether `bytes` is a public key the graph's `algorithm` can verify with. It parses no
/// ML-DSA-65 key: it makes the checks that decide whether one parses, and no more.
pub(crate) fn key_usable(algorithm: &str, bytes: &[u8]) -> bool {
    match algorithm {
        ALG_ED25519 => ed25519_public(bytes).is_ok(),
        ALG_ES256 => p256_public(bytes).is_ok(),
        ALG_ML_DSA_65 => pq::ml_public_der(bytes).is_some(),
        ALG_ED25519_ML_DSA_65 => pq::hybrid_public_der(bytes).is_ok(),
        _ => false,
    }
}

/// Verify in the complete-work mode, without a kernel: the twin of [`crate::verify`] that
/// always does the signature math (see [the crate documentation](crate#the-typed-verdict-and-the-complete-work-mode-ledger-5318)).
///
/// `public_key` is the signer's key, if the caller has one. `decoy` is asked for the decoy
/// public key of the graph's `sig:algorithm` (its argument) when that key is needed: when
/// `public_key` is `None`, or cannot be used for that algorithm. With no key, the verdict is
/// about the decoy, but it is never `valid`: a decoy that verifies answers what a failed
/// signature does. With an unusable key, the answer is that key's error, and the decoy is
/// only verified against.
///
/// The answer is [`crate::verify`]'s for the same key. It is never `valid` where that would
/// not be, and never `valid` without a key.
///
/// ```
/// // An Ed25519 graph, checked against a P-256 key: the default's error, after the math.
/// const P256: &str = "-----BEGIN PUBLIC KEY-----\n\
///     MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHhhTL9R1TALzBB2cdc6zO4P/2BrH\n\
///     zk/ogsyxyYvFiW6kbDEcTi/0DdlqNlPm5FRF0y3+SG7O11x6kMahiIHAow==\n\
///     -----END PUBLIC KEY-----\n";
/// let graph = "@prefix sig: <https://ikigai-rs.dev/ns/sign#> .\n\
///     <urn:example:s> a sig:Signature ; sig:algorithm \"Ed25519\" ; sig:value \"AAAA\" ;\n\
///     sig:contentHash \"sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\" .\n";
/// let complete = ikigai_sign::verify_complete(b"hello", graph, Some(P256.as_bytes()), |_| None);
/// let default = ikigai_sign::verify(b"hello", graph, P256.as_bytes());
/// assert_eq!(complete, default);
/// assert!(complete.unwrap_err().to_string().starts_with("the public key is a P-256 (ES256) key"));
/// ```
pub fn verify_complete(
    message: &[u8],
    signature_graph: &str,
    public_key: Option<&[u8]>,
    decoy: impl FnOnce(&str) -> Option<Vec<u8>>,
) -> Result<Verdict, VerifyError> {
    let fields = parse_sig_graph(signature_graph).map_err(VerifyError)?;
    let decoy = if needs_decoy(&fields.algorithm, public_key) {
        decoy(&fields.algorithm)
    } else {
        None
    };
    let plan = plan(&fields, public_key, decoy.as_deref());
    verify_message_complete(message, &fields, plan).map_err(VerifyError)
}

/// Whether the decoy is needed: the algorithm is one this module verifies, and the key is
/// absent or cannot be used for it.
pub(crate) fn needs_decoy(algorithm: &str, key: Option<&[u8]>) -> bool {
    supported(algorithm) && key.is_none_or(|k| !key_usable(algorithm, k))
}

/// What the mode does for one verification: the check whose math always runs, and the answer
/// the default gives, when that answer was reached before the math.
pub(crate) struct Plan {
    /// The signature math. `None` only for an algorithm this module does not verify.
    work: Option<Check>,
    /// The default's answer when it is decided without the math (a different signer, a
    /// high-S signature, a value or key that cannot be used, an unsupported algorithm);
    /// `None` when the math decides, and then `work` is the default's own check.
    decided: Option<Result<Verdict, String>>,
    /// There was no `key`: the verdict is about the decoy, and a decoy is never the signer
    /// the caller asked about, so its math never answers `valid` (ledger #5318).
    decoy_only: bool,
}

/// Plan the mode for `fields`: `key` is the key the verdict is about (the decoy when there is
/// none, which can never make the answer `valid`), and the first of `key` and `decoy` that
/// the graph's algorithm can use is the key the math runs against, else the built-in
/// stand-in. Each key is parsed at most once, and exactly one is parsed in every case where
/// the algorithm's keys are costly to parse (ML-DSA-65 and the hybrid): see the README.
pub(crate) fn plan(fields: &SigFields, key: Option<&[u8]>, decoy: Option<&[u8]>) -> Plan {
    if !supported(&fields.algorithm) {
        return Plan {
            work: None,
            decided: Some(Ok(unsupported_algorithm_verdict(&fields.algorithm))),
            decoy_only: false,
        };
    }
    let decoy_only = key.is_none();
    let usable = |k: &[u8]| parse_key(&fields.algorithm, k).ok().flatten();
    // The default's own preparation, with its errors and early verdicts, unchanged; the key
    // it parses is the one the math reuses.
    let (default, math_key) = match key.or(decoy).map(|k| parse_key(&fields.algorithm, k)) {
        Some(Ok(Some(parsed))) => (prepare_parsed(fields, &parsed), Some(parsed)),
        // A key of another algorithm, or unreadable: its error, after the math against the
        // decoy when there is one (a usable `key` is never followed by a decoy).
        Some(Err(e)) => (Err(e), key.and(decoy).and_then(usable)),
        Some(Ok(None)) | None => (
            Err(format!(
                "no public key to verify the {} signature with: give `key`, or a `decoy` template",
                fields.algorithm
            )),
            None,
        ),
    };
    let (work, decided) = match default {
        Ok(Check::Decided(verdict)) => {
            (stand_in_check(fields, math_key.as_ref()), Some(Ok(verdict)))
        }
        Ok(check) => (Some(check), None),
        Err(e) => (stand_in_check(fields, math_key.as_ref()), Some(Err(e))),
    };
    Plan {
        work,
        decided,
        decoy_only,
    }
}

/// The mode over a message held whole: the twin of [`verify_message`].
pub(crate) fn verify_message_complete(
    message: &[u8],
    fields: &SigFields,
    plan: Plan,
) -> Result<Verdict, String> {
    let Plan {
        mut work,
        decided,
        decoy_only,
    } = plan;
    if let Some(work) = &mut work {
        work.update(message);
    }
    conclude(
        fields,
        Sha256::new_with_prefix(message),
        work,
        decided,
        decoy_only,
    )
}

/// The mode over a streamed message: the twin of [`verify_body`], reading it once, always
/// (also under a `sig:contentHash` tag this module does not compute).
pub(crate) async fn verify_body_complete(
    message: Body,
    fields: &SigFields,
    plan: Plan,
) -> CoreResult<Result<Verdict, String>> {
    let Plan {
        mut work,
        decided,
        decoy_only,
    } = plan;
    let mut digest = Sha256::new();
    read_pass(message, |chunk| {
        digest.update(chunk);
        if let Some(work) = &mut work {
            work.update(chunk);
        }
    })
    .await?;
    Ok(conclude(fields, digest, work, decided, decoy_only))
}

/// Do the math, then answer in the default's order: the digest tag, the content hash, then
/// what was decided before the math, then the math.
fn conclude(
    fields: &SigFields,
    digest: Sha256,
    work: Option<Check>,
    decided: Option<Result<Verdict, String>>,
    decoy_only: bool,
) -> Result<Verdict, String> {
    let worked = work.map(|w| w.finish(digest.clone(), true));
    let signed_hex = match content_hash_sha256_hex(&fields.content_hash) {
        Ok(hex) => hex,
        Err(tag) => return Ok(unsupported_hash_verdict(&fields.algorithm, tag)),
    };
    let recomputed = to_hex(&digest.finalize());
    if recomputed != signed_hex {
        return Ok(content_hash_mismatch(fields, &recomputed));
    }
    match decided {
        Some(answer) => answer,
        // `decided` is `None` only when `work` is the default's own check, which ran.
        None => Ok(match worked {
            // The decoy verified: it signed this graph, but it is not a key the caller asked
            // about. The answer a failed signature gets.
            Some(v) if v.is_valid() && decoy_only => does_not_verify(&fields.algorithm, None),
            Some(v) => v,
            None => does_not_verify(&fields.algorithm, None),
        }),
    }
}

/// The check the math runs when the default decided without it: against `key` (the first of
/// the caller's key and the decoy the algorithm can use, already parsed), else the stand-in
/// key, over the decoded `sig:value` where it has the algorithm's shape (else the stand-in
/// signature). Its verdict is never used.
fn stand_in_check(fields: &SigFields, key: Option<&ParsedKey>) -> Option<Check> {
    let stand_in = stand_in()?;
    // Always decoded, whatever else is wrong.
    let value = B64.decode(fields.value_b64.as_bytes()).ok();
    let unused = String::new;
    // The stand-in ML-DSA-65 key is decoded (expanded) afresh each time, as a caller's key
    // would be, so a case with no usable key costs the same expansion as one with a key.
    let stand_in_ml = || pq::decode_ml_public(&stand_in.ml_der).map(Box::new);
    Some(match (fields.algorithm.as_str(), key) {
        (ALG_ED25519, key) => {
            let key = match key {
                Some(ParsedKey::Ed25519(k)) => *k,
                _ => stand_in.ed_key,
            };
            let (verifier, signature) = ed25519_verifier(&key, value.as_deref(), stand_in)?;
            Check::Ed25519 {
                verifier: Box::new(verifier),
                order_ok: ed25519_order_ok(&key, &signature),
                signer_b64: unused(),
            }
        }
        (ALG_ES256, key) => {
            let key = match key {
                Some(ParsedKey::Es256(k)) => k.clone(),
                _ => Box::new(stand_in.p256_key),
            };
            let signature = value
                .and_then(|v| P256Signature::from_slice(&v).ok())
                .map(|s| s.normalize_s().unwrap_or(s))
                .unwrap_or(stand_in.p256_sig);
            Check::Es256 {
                key,
                signature,
                signer_b64: unused(),
            }
        }
        (ALG_ML_DSA_65, key) => {
            let key = match key {
                Some(ParsedKey::MlDsa65(k)) => k.clone(),
                _ => stand_in_ml()?,
            };
            let signature = value
                .filter(|v| v.len() == ML_DSA_65_SIGNATURE_LEN)
                .and_then(|v| pq::ml_signature(&v))
                .unwrap_or_else(|| stand_in.ml_sig.clone());
            Check::MlDsa65 {
                mu: pq::Mu::new(&pq::ml_public_bytes(&key)),
                key,
                signature: Box::new(signature),
                signer_b64: unused(),
            }
        }
        (ALG_ED25519_ML_DSA_65, key) => {
            let (ed, ml) = match key {
                Some(ParsedKey::Hybrid(ed, ml)) => (ed.clone(), ml.clone()),
                _ => (Box::new(stand_in.ed_key), stand_in_ml()?),
            };
            let value = value.filter(|v| v.len() == 64 + ML_DSA_65_SIGNATURE_LEN);
            let (ed_bytes, ml_bytes) = match &value {
                Some(v) => (Some(&v[..64]), Some(&v[64..])),
                None => (None, None),
            };
            let ed_signature = ed_bytes
                .and_then(|b| Signature::from_slice(b).ok())
                .unwrap_or(stand_in.ed_sig);
            let ml_signature = ml_bytes
                .and_then(pq::ml_signature)
                .unwrap_or_else(|| stand_in.ml_sig.clone());
            Check::Hybrid {
                ed,
                ml,
                ed_signature: Box::new(ed_signature),
                ml_signature: Box::new(ml_signature),
                prehash: Sha512::new(),
                signer_b64: unused(),
            }
        }
        _ => return None,
    })
}

/// An Ed25519 stream verifier over `value` when it is a signature `verify_stream` takes,
/// else over the stand-in signature, which it always takes.
fn ed25519_verifier(
    key: &VerifyingKey,
    value: Option<&[u8]>,
    stand_in: &StandIn,
) -> Option<(StreamVerifier, Signature)> {
    let given = value
        .and_then(|v| Signature::from_slice(v).ok())
        .and_then(|s| key.verify_stream(&s).ok().map(|v| (v, s)));
    given.or_else(|| {
        key.verify_stream(&stand_in.ed_sig)
            .ok()
            .map(|v| (v, stand_in.ed_sig))
    })
}

/// A key and a signature of each algorithm, for the math when the caller's cannot be used:
/// public keys from fixed seeds, and each one's real signature over a fixed message, so the
/// math runs to its last step (a signature that failed to decode would stop it early). Their
/// result is never an answer: see [`plan`], which uses them only when the answer is decided.
struct StandIn {
    ed_key: VerifyingKey,
    ed_sig: Signature,
    p256_key: P256VerifyingKey,
    p256_sig: P256Signature,
    /// The stand-in ML-DSA-65 public key as SPKI DER, decoded at each use.
    ml_der: Vec<u8>,
    ml_sig: pq::MlSignature,
}

/// The message the stand-in signatures sign.
const STAND_IN_MESSAGE: &[u8] = b"ikigai-sign: stand-in for the complete-work verify mode";

/// The stand-ins, built once per process. `None` would mean a fixed seed failed to make a
/// key, which it does not; the mode then does no math rather than panic.
fn stand_in() -> Option<&'static StandIn> {
    static STAND_IN: OnceLock<Option<StandIn>> = OnceLock::new();
    STAND_IN
        .get_or_init(|| {
            let ed = SigningKey::from_bytes(&[0x5a; 32]);
            let p256 = P256SigningKey::from_slice(&[0x5a; 32]).ok()?;
            let p256_sig: P256Signature = p256.sign(STAND_IN_MESSAGE);
            let ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[0x5a; 32].into());
            let ml_key = ml.expanded_key().verifying_key();
            let mut mu = pq::Mu::new(&pq::ml_public_bytes(&ml_key));
            mu.update(STAND_IN_MESSAGE);
            let ml_sig = pq::ml_signature(&pq::ml_sign_mu(ml.expanded_key(), &mu.finish()))?;
            let ml_der = {
                use ml_dsa::pkcs8::spki::EncodePublicKey as _;
                ml_key.to_public_key_der().ok()?.into_vec()
            };
            Some(StandIn {
                ed_key: ed.verifying_key(),
                ed_sig: ed.sign(STAND_IN_MESSAGE),
                p256_key: *p256.verifying_key(),
                p256_sig: p256_sig.normalize_s().unwrap_or(p256_sig),
                ml_der,
                ml_sig,
            })
        })
        .as_ref()
}
