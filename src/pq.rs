//! ML-DSA-65 (FIPS 204) and the Ed25519 + ML-DSA-65 hybrid: key parsing, signing and the
//! one-pass verification state. Kernel-free and total like the rest of the pure core; the
//! dispatch on `sig:algorithm` lives in `lib.rs`.
//!
//! **ML-DSA-65** signs with FIPS 204's deterministic variant (`rnd` = 32 zero bytes) and an
//! empty context string, so the signature-graph stays deterministic and content-addressable,
//! as it is for Ed25519 and ES256. The message representative `mu` is computed here
//! ("external mu", FIPS 204 section 6.2: `mu = SHAKE256(tr || 0x00 || 0x00 || M)`, with
//! `tr = SHAKE256(pk)`), so a streamed message is signed and verified in ONE pass. The result
//! is the same signature `ML-DSA.Sign(sk, M, ctx = "")` gives; a test pins that.
//!
//! **The hybrid** `Ed25519+ML-DSA-65` signs `M' = HYBRID_LABEL || 0x00 || SHA-512(M)` with
//! BOTH keys, and verifies only if BOTH signatures verify. The label keeps either half from
//! being lifted out as a plain Ed25519 or ML-DSA-65 signature over `M`; the prehash makes it
//! one pass over `M`.

use crate::{as_pem, pem_blocks, B64, HYBRID_LABEL};
use ed25519_dalek::pkcs8::{spki::DecodePublicKey as _, DecodePrivateKey as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ml_dsa::pkcs8::spki::DecodePublicKey as _;
use ml_dsa::pkcs8::DecodePrivateKey as _;
use ml_dsa::{EncodedSignature, ExpandedSigningKey, MlDsa65, VerifyingKey as MlVerifyingKey};
use sha2::{Digest as _, Sha512};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use base64::Engine as _;

/// An ML-DSA-65 private key.
pub(crate) type MlSigningKey = ExpandedSigningKey<MlDsa65>;
/// An ML-DSA-65 public key.
pub(crate) type MlPublicKey = MlVerifyingKey<MlDsa65>;
/// An ML-DSA-65 signature.
pub(crate) type MlSignature = ml_dsa::Signature<MlDsa65>;

/// FIPS 204's 64-byte `mu`, as `ml-dsa` takes it.
pub(crate) type MuBytes = ml_dsa::common::array::Array<u8, ml_dsa::common::typenum::U64>;

/// FIPS 204's `mu` for an empty context, built as the message streams in.
#[derive(Clone)]
pub(crate) struct Mu(Shake256);

impl Mu {
    /// Seed `mu` for the public key `pk` (its 1,952-byte FIPS 204 encoding):
    /// `tr = SHAKE256(pk, 64)`, then absorb `tr || 0x00 (pure, not prehash) || 0x00 (ctx length)`.
    pub(crate) fn new(pk: &[u8]) -> Mu {
        let mut tr = [0u8; 64];
        let mut h = Shake256::default();
        h.update(pk);
        h.finalize_xof().read(&mut tr);
        let mut h = Shake256::default();
        h.update(&tr);
        h.update(&[0x00, 0x00]);
        Mu(h)
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    pub(crate) fn finish(self) -> MuBytes {
        let mut mu = [0u8; 64];
        self.0.finalize_xof().read(&mut mu);
        mu.into()
    }
}

/// The ML-DSA-65 public key's FIPS 204 encoding (1,952 bytes).
pub(crate) fn ml_public_bytes(key: &MlPublicKey) -> Vec<u8> {
    key.encode().to_vec()
}

/// Sign a finished `mu` with the deterministic variant. Returns the 3,309-byte encoding.
pub(crate) fn ml_sign_mu(key: &MlSigningKey, mu: &MuBytes) -> Vec<u8> {
    key.sign_mu_deterministic(mu).encode().to_vec()
}

/// The hybrid's signed message `M' = HYBRID_LABEL || 0x00 || SHA-512(M)`, from the finished
/// SHA-512 of `M`.
pub(crate) fn hybrid_message(prehash: Sha512) -> Vec<u8> {
    let mut m = Vec::with_capacity(HYBRID_LABEL.len() + 1 + 64);
    m.extend_from_slice(HYBRID_LABEL.as_bytes());
    m.push(0x00);
    m.extend_from_slice(&prehash.finalize());
    m
}

/// Sign the hybrid's `M'` with both keys: `(Ed25519 R||S, ML-DSA-65 signature)`.
pub(crate) fn hybrid_sign(
    ed: &SigningKey,
    ml: &MlSigningKey,
    prehash: Sha512,
) -> Result<Vec<u8>, String> {
    let m = hybrid_message(prehash);
    let ed_sig: Signature = ed.sign(&m);
    let ml_sig = ml
        .sign_deterministic(&m, &[])
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;
    let mut out = ed_sig.to_bytes().to_vec();
    out.extend_from_slice(&ml_sig.encode());
    Ok(out)
}

/// The hybrid's `sig:signer` bytes: Ed25519's raw 32 bytes, then ML-DSA-65's 1,952.
pub(crate) fn hybrid_public_bytes(ed: &VerifyingKey, ml: &MlPublicKey) -> Vec<u8> {
    let mut out = ed.to_bytes().to_vec();
    out.extend_from_slice(&ml.encode());
    out
}

/// Parse an ML-DSA-65 PKCS8 private key (PEM or DER) in the seed form of RFC 9881, or the
/// expanded form. `None` if it is not an ML-DSA-65 key at all.
pub(crate) fn parse_ml_private(bytes: &[u8]) -> Option<MlSigningKey> {
    let der = single_der(bytes, "PRIVATE KEY")?;
    if let Ok(k) = ml_dsa::SigningKey::<MlDsa65>::from_pkcs8_der(&der) {
        return Some(k.expanded_key().clone());
    }
    MlSigningKey::from_pkcs8_der(&der).ok()
}

/// Parse an ML-DSA-65 SPKI public key (PEM or DER). This is the costly step: the key is
/// EXPANDED (its matrix sampled and transformed), about as long as one verification.
pub(crate) fn parse_ml_public(bytes: &[u8]) -> Option<MlPublicKey> {
    decode_ml_public(&ml_public_der(bytes)?)
}

/// The SPKI DER of `bytes` if it is an ML-DSA-65 public key, WITHOUT expanding it (ledger
/// #5318). Exactly the checks `VerifyingKey::from_public_key_der` makes before its
/// infallible decode (ml-dsa 0.1's `TryFrom<SubjectPublicKeyInfoRef>`: the SPKI parses, the
/// OID is ML-DSA-65's, there are no parameters, the key is a whole-byte bit string of
/// 1,952 bytes), so it is `Some` exactly when [`parse_ml_public`] is.
pub(crate) fn ml_public_der(bytes: &[u8]) -> Option<Vec<u8>> {
    let der = single_der(bytes, "PUBLIC KEY")?;
    ml_spki_ok(&der).then_some(der)
}

/// The checks of [`ml_public_der`] on one DER block.
fn ml_spki_ok(der: &[u8]) -> bool {
    use ml_dsa::pkcs8::spki::{AssociatedAlgorithmIdentifier, SubjectPublicKeyInfoRef};
    let Ok(spki) = SubjectPublicKeyInfoRef::try_from(der) else {
        return false;
    };
    spki.algorithm
        .assert_algorithm_oid(MlDsa65::ALGORITHM_IDENTIFIER.oid)
        .is_ok()
        && spki.algorithm.parameters.is_none()
        && spki
            .subject_public_key
            .as_bytes()
            .is_some_and(|k| ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(k).is_ok())
}

/// Decode (and expand) an ML-DSA-65 SPKI DER block. Every expansion of a key read from
/// outside goes through here, so the tests can count them.
pub(crate) fn decode_ml_public(der: &[u8]) -> Option<MlPublicKey> {
    crate::note_ml_expansion();
    MlPublicKey::from_public_key_der(der).ok()
}

/// The DER of `bytes`: itself, or the one PEM block it holds, which must carry `label`.
fn single_der(bytes: &[u8], label: &str) -> Option<Vec<u8>> {
    match as_pem(bytes) {
        Some(pem) => match pem_blocks(pem).ok()?.as_slice() {
            [(l, der)] if l == label => Some(der.clone()),
            _ => None,
        },
        None => Some(bytes.to_vec()),
    }
}

/// The PEM blocks of a hybrid key file, if `bytes` is one: PEM text with two or more blocks,
/// all labeled `label`. Anything else is `None` and is read as a single key.
pub(crate) fn hybrid_blocks(bytes: &[u8], label: &str) -> Option<Vec<Vec<u8>>> {
    let blocks = pem_blocks(as_pem(bytes)?).ok()?;
    (blocks.len() >= 2 && blocks.iter().all(|(l, _)| l == label))
        .then(|| blocks.into_iter().map(|(_, der)| der).collect())
}

/// A hybrid private key: a PEM file holding exactly two `PRIVATE KEY` blocks, one Ed25519 and
/// one ML-DSA-65 PKCS8 key, in either order.
pub(crate) fn parse_hybrid_private(
    blocks: &[Vec<u8>],
) -> Result<(SigningKey, MlSigningKey), String> {
    let mut ed = None;
    let mut ml = None;
    for (i, der) in blocks.iter().enumerate() {
        if let Ok(k) = SigningKey::from_pkcs8_der(der) {
            if ed.replace(k).is_some() {
                return Err(hybrid_key_error("holds two Ed25519 keys"));
            }
        } else if let Some(k) = parse_ml_private(der) {
            if ml.replace(k).is_some() {
                return Err(hybrid_key_error("holds two ML-DSA-65 keys"));
            }
        } else {
            return Err(hybrid_key_error(&format!(
                "has a block (number {}) that is neither an Ed25519 nor an ML-DSA-65 PKCS8 key",
                i + 1
            )));
        }
    }
    match (ed, ml) {
        (Some(ed), Some(ml)) if blocks.len() == 2 => Ok((ed, ml)),
        _ => Err(hybrid_key_error(&format!("has {} blocks", blocks.len()))),
    }
}

/// A hybrid public key: a PEM file holding exactly two `PUBLIC KEY` blocks, one Ed25519 and
/// one ML-DSA-65 SPKI key, in either order.
pub(crate) fn parse_hybrid_public(bytes: &[u8]) -> Result<(VerifyingKey, MlPublicKey), String> {
    let (ed, ml) = hybrid_public_der(bytes)?;
    // `ml` passed the checks the decoder makes, so this always decodes.
    let ml = decode_ml_public(&ml).ok_or_else(|| {
        format!(
            "not a {} public key: its ML-DSA-65 block does not decode",
            crate::ALG_ED25519_ML_DSA_65
        )
    })?;
    Ok((ed, ml))
}

/// [`parse_hybrid_public`] without expanding the ML-DSA-65 key (ledger #5318): the Ed25519
/// key and the ML-DSA-65 block's DER, with the same errors, `Ok` exactly when it is.
pub(crate) fn hybrid_public_der(bytes: &[u8]) -> Result<(VerifyingKey, Vec<u8>), String> {
    let blocks =
        hybrid_blocks(bytes, "PUBLIC KEY").ok_or_else(|| match crate::name_public_key(bytes) {
            Some(kind) => crate::wrong_algorithm_key(crate::ALG_ED25519_ML_DSA_65, kind),
            None => format!(
                "not a {} public key: expected PEM text with two `PUBLIC KEY` blocks, one \
                 Ed25519 and one ML-DSA-65",
                crate::ALG_ED25519_ML_DSA_65
            ),
        })?;
    // Read the blocks without expanding an ML-DSA-65 key: the caller expands the one this
    // key uses, once (ledger #5318). The same keys accepted, the same errors.
    let mut ed = None;
    let mut ml = None;
    for der in &blocks {
        if let Ok(k) = VerifyingKey::from_public_key_der(der) {
            ed.get_or_insert(k);
        } else if ml_spki_ok(der) {
            ml.get_or_insert(der);
        }
    }
    match (ed, ml) {
        (Some(ed), Some(ml)) if blocks.len() == 2 => Ok((ed, ml.clone())),
        _ => Err(format!(
            "not a {} public key: it must hold exactly one Ed25519 and one ML-DSA-65 \
             `PUBLIC KEY` block",
            crate::ALG_ED25519_ML_DSA_65
        )),
    }
}

fn hybrid_key_error(what: &str) -> String {
    format!(
        "not a usable {} private key: a hybrid key file is PEM text with exactly two \
         `PRIVATE KEY` blocks, one Ed25519 and one ML-DSA-65, and this one {what}",
        crate::ALG_ED25519_ML_DSA_65
    )
}

/// Decode a `sig:value` as exactly `len` bytes of base64, naming the algorithm otherwise.
pub(crate) fn decode_value(value_b64: &str, len: usize, what: &str) -> Result<Vec<u8>, String> {
    let bytes = B64
        .decode(value_b64.as_bytes())
        .map_err(|e| format!("sig:value is not valid base64: {e}"))?;
    if bytes.len() != len {
        return Err(format!(
            "sig:value is not a {len}-byte {what} signature (it is {} bytes)",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// An ML-DSA-65 signature from its 3,309 bytes; `None` if the encoding is not canonical
/// (FIPS 204's sigDecode rejects it, so it can verify for no message).
pub(crate) fn ml_signature(bytes: &[u8]) -> Option<MlSignature> {
    let enc = EncodedSignature::<MlDsa65>::try_from(bytes).ok()?;
    MlSignature::decode(&enc)
}
