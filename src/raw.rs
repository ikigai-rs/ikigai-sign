//! The bare-signature and JWK endpoints (ledger #4248): `urn:sign:raw`, `urn:sign:jwk` and
//! `urn:sign:jwk-thumbprint`. See [`crate::space_with_raw_keys`] for who may sign bare bytes.

use crate::jwk::{PublicJwk, MEDIA_JWK};
use crate::{
    read_bytes, resolve_key, AnySigner, CAP_SIGN, CAP_SIGN_RAW, MEDIA_PLAIN, RDFS_RESOURCE,
    XSD_STRING,
};
use async_trait::async_trait;
use ikigai_core::{
    ArgSpec, Description, Endpoint, Error as CoreError, FailureClass, Invocation, ReprType,
    Representation, Result as CoreResult, Verb,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::Signature as P256Signature;
use std::collections::BTreeSet;
use std::sync::Arc;

/// The media type of a bare signature: its bytes, nothing around them.
const MEDIA_OCTETS: &str = "application/octet-stream";

/// `urn:sign:raw` — sign `in` with the `key` private key and answer the bare signature bytes.
/// Requires [`CAP_SIGN_RAW`], and only the keys the host named sign.
pub(crate) struct Raw {
    /// The key IRIs the host named, compared exactly. Empty: no key signs bare bytes.
    pub(crate) keys: Arc<BTreeSet<String>>,
}

#[async_trait]
impl Endpoint for Raw {
    async fn invoke(&self, inv: &Invocation<'_>) -> CoreResult<Representation> {
        // As on `urn:sign:sign`: the kernel refused a caller without the capability before
        // dispatch; this is the second line, and it runs before any argument or key is read.
        if !inv.capability.allows(CAP_SIGN_RAW) {
            return Err(CoreError::Denied(
                format!(
                    "urn:sign:raw requires the {CAP_SIGN_RAW} capability; {CAP_SIGN} alone \
                     signs only a signature-graph"
                )
                .into(),
            ));
        }
        // The host's list, checked on the IRI before the key is resolved, so a key nobody
        // named is never read. Exact comparison: another spelling of a named key is refused.
        let key_uri = inv.inline_str("key")?;
        if !self.keys.contains(key_uri) {
            return Err(CoreError::Denied(
                format!(
                    "urn:sign:raw: the host has not named the key `{key_uri}` for signing bare \
                     bytes; a host names each such key when it mounts the module \
                     (ikigai_sign::space_with_raw_keys)"
                )
                .into(),
            ));
        }
        let message = read_bytes(inv, &["in", "content"])?;
        let key_repr = resolve_key(inv, "urn:sign:raw").await?;
        let signer = AnySigner::parse(&key_repr.bytes)
            .map_err(|e| CoreError::Endpoint(format!("urn:sign:raw: {e}")))?;
        let signature = raw_sign(message, &signer)
            .map_err(|e| CoreError::Endpoint(format!("urn:sign:raw: {e}")))?;
        Ok(
            Representation::new(ReprType::new(MEDIA_OCTETS), signature.to_vec())
                // Deterministic (Ed25519; ES256 by RFC 6979, low-S), and the key read through the
                // kernel folds its freshness in, exactly as on `urn:sign:sign`.
                .cacheable(),
        )
    }

    fn name(&self) -> &str {
        "raw"
    }

    fn describe(&self) -> Description {
        Description::new("raw")
            .title("Sign bare bytes (Ed25519 or ES256), answering the signature itself")
            .summary(
                "Sign bytes with a kernel-resolved PKCS8 (or SEC1 P-256) private key and answer \
                 the bare signature, 64 bytes: Ed25519's R||S, or ES256's r||s (fixed width, \
                 low-S, RFC 6979 deterministic), the form JWS and HTTP Message Signatures \
                 (RFC 9421) carry. Pass the bytes as `in` (or pipe them as `content`) and the \
                 private-key resource URI as `key=`. Requires the urn:cap:sign:raw \
                 capability, and only a key the host named when it mounted the module signs; \
                 none does until it names one.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .requires(CAP_SIGN_RAW)
            .input(
                ArgSpec::new("in")
                    .summary("the bytes to sign (positional/named, or piped as `content`)")
                    .class(XSD_STRING),
            )
            .input(
                ArgSpec::new("content")
                    .summary("the bytes to sign — the piped-in alternative to `in`")
                    .class(XSD_STRING)
                    .optional(),
            )
            .input(
                ArgSpec::new("key")
                    .summary(
                        "URI (urn: or file: only) of the PRIVATE key resource, one the host \
                         named for bare-byte signing — PKCS8 Ed25519 or P-256, or SEC1 P-256; \
                         PEM or DER — resolved through the kernel",
                    )
                    .class(RDFS_RESOURCE),
            )
            .output(MEDIA_OCTETS)
            .fails(FailureClass::Unknown)
    }
}

/// The bare 64-byte signature of `message`: Ed25519's `R‖S`, or ES256's `r‖s` in its low-S
/// form, byte-identical to the `sig:value` `urn:sign:sign` writes for the same key and bytes.
/// The post-quantum keys are refused: no JWS or RFC 9421 algorithm names them.
pub(crate) fn raw_sign(message: &[u8], signer: &AnySigner) -> Result<[u8; 64], String> {
    match signer {
        AnySigner::Ed25519(k) => Ok(k.sign(message).to_bytes()),
        AnySigner::Es256(k) => {
            let sig: P256Signature = k.sign(message);
            Ok(sig.normalize_s().unwrap_or(sig).to_bytes().into())
        }
        AnySigner::MlDsa65(_) | AnySigner::Hybrid(..) => Err(format!(
            "the key is an {} key; bare-byte signing takes an Ed25519 or P-256 (ES256) key",
            signer.algorithm()
        )),
    }
}

/// Resolve the `key` public key through the kernel and read it as a JWK. Open: a public key
/// is public.
async fn public_jwk(inv: &Invocation<'_>, iri: &str) -> CoreResult<PublicJwk> {
    let key_repr = resolve_key(inv, iri).await?;
    PublicJwk::from_spki(&key_repr.bytes).map_err(|e| CoreError::Endpoint(format!("{iri}: {e}")))
}

/// The `key` input both JWK endpoints take.
fn public_key_input() -> ArgSpec {
    ArgSpec::new("key")
        .summary(
            "URI (urn: or file: only) of the SPKI PUBLIC key resource (PEM or DER) — Ed25519 \
             or P-256 — resolved through the kernel",
        )
        .class(RDFS_RESOURCE)
}

/// `urn:sign:jwk` — the `key` public key as a JWK. Open.
pub(crate) struct Jwk;

#[async_trait]
impl Endpoint for Jwk {
    async fn invoke(&self, inv: &Invocation<'_>) -> CoreResult<Representation> {
        let jwk = public_jwk(inv, "urn:sign:jwk").await?;
        Ok(Representation::new(ReprType::new(MEDIA_JWK), jwk.to_json().into_bytes()).cacheable())
    }

    fn name(&self) -> &str {
        "jwk"
    }

    fn describe(&self) -> Description {
        Description::new("jwk")
            .title("Public key as a JWK (Ed25519 OKP or P-256 EC)")
            .summary(
                "Read a kernel-resolved SPKI public key and answer it as a JSON Web Key \
                 (application/jwk+json): OKP with crv Ed25519 (RFC 8037), or EC with crv P-256 \
                 (RFC 7518). Only the required members, in lexicographic order, so the answer \
                 is also the RFC 7638 thumbprint input; never a private member. Pass the \
                 public-key resource URI as `key=`. Open — no capability required.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .input(public_key_input())
            .output(MEDIA_JWK)
            .fails(FailureClass::Unknown)
    }
}

/// `urn:sign:jwk-thumbprint` — the RFC 7638 SHA-256 thumbprint of the `key` public key's JWK,
/// base64url, as text. Open.
pub(crate) struct JwkThumbprint;

#[async_trait]
impl Endpoint for JwkThumbprint {
    async fn invoke(&self, inv: &Invocation<'_>) -> CoreResult<Representation> {
        let jwk = public_jwk(inv, "urn:sign:jwk-thumbprint").await?;
        Ok(Representation::new(
            ReprType::new(MEDIA_PLAIN).with_param("charset", "utf-8"),
            jwk.thumbprint().into_bytes(),
        )
        .cacheable())
    }

    fn name(&self) -> &str {
        "jwk-thumbprint"
    }

    fn describe(&self) -> Description {
        Description::new("jwk-thumbprint")
            .title("JWK Thumbprint (RFC 7638, SHA-256) of a public key")
            .summary(
                "Read a kernel-resolved SPKI public key (Ed25519 or P-256) and answer the RFC \
                 7638 SHA-256 thumbprint of its JWK, base64url without padding (43 \
                 characters, text/plain): the value a DPoP `jkt` (RFC 9449) carries. Pass the \
                 public-key resource URI as `key=`. Open — no capability required.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .input(public_key_input())
            .output(MEDIA_PLAIN)
            .fails(FailureClass::Unknown)
    }
}
