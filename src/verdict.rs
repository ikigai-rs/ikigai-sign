//! The typed verdict (ledger #5318): what `urn:sign:verify` concluded, as values a program
//! reads instead of a text prefix it compares.
//!
//! A [`Verdict`] carries the [`Outcome`], the [`Reason`] and the signature-graph's
//! `sig:algorithm`, and renders to the `text/plain` answer the endpoint has always given
//! ([`Verdict::render`], unchanged by a byte), or to one JSON object ([`Verdict::to_json`]),
//! the endpoint's `format=json` face. [`crate::verify`] reaches it without a kernel.
//!
//! ```
//! use ikigai_sign::{Outcome, Reason};
//!
//! // RFC 8037 appendix A.1's published Ed25519 key, PKCS8 and SPKI.
//! const PUBLIC: &str = "-----BEGIN PUBLIC KEY-----\n\
//!     MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n\
//!     -----END PUBLIC KEY-----\n";
//! let graph = "@prefix sig: <https://ikigai-rs.dev/ns/sign#> .\n\
//!     <urn:example:s> a sig:Signature ; sig:algorithm \"Ed25519\" ;\n\
//!     sig:value \"AAAA\" ; sig:contentHash \"sha256:00\" .\n";
//!
//! let verdict = ikigai_sign::verify(b"hello", graph, PUBLIC.as_bytes()).unwrap();
//! assert_eq!(verdict.outcome(), Outcome::Invalid);
//! assert_eq!(verdict.reason(), Reason::ContentHashMismatch);
//! assert_eq!(verdict.algorithm(), "Ed25519");
//! assert!(verdict.render().starts_with("invalid: content hash mismatch"));
//! assert!(!verdict.is_valid());
//! ```

use std::fmt;

/// The media type of [`Verdict::to_json`]: the `format=json` face of `urn:sign:verify`.
pub const MEDIA_VERDICT_JSON: &str = "application/json";

/// Whether the signature verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// The signature verifies, strictly, against the public key, over these bytes.
    Valid,
    /// It does not; [`Reason`] says why.
    Invalid,
}

impl Outcome {
    /// The outcome's word, as the text answer begins with it: `valid` or `invalid`.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Valid => "valid",
            Outcome::Invalid => "invalid",
        }
    }
}

/// Why the verdict is what it is. New reasons may be added; a program that does not know one
/// treats it as `Invalid`, which [`Verdict::outcome`] already says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The signature verifies (the one reason for [`Outcome::Valid`]).
    Verified,
    /// The bytes' SHA-256 is not the graph's `sig:contentHash`.
    ContentHashMismatch,
    /// The graph's `sig:contentHash` names a digest this module does not compute.
    UnsupportedContentHash,
    /// The graph's `sig:algorithm` is not one this module verifies.
    UnsupportedAlgorithm,
    /// The graph's `sig:signer` is not the public key given.
    SignerMismatch,
    /// An ES256 signature in its high-S form, which this module never accepts.
    HighS,
    /// The signature does not verify against the public key (for the hybrid, the text says
    /// which half failed).
    DoesNotVerify,
}

impl Reason {
    /// The reason's stable name, as the JSON face writes it: `verified`,
    /// `content-hash-mismatch`, `unsupported-content-hash`, `unsupported-algorithm`,
    /// `signer-mismatch`, `high-s` or `does-not-verify`.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Verified => "verified",
            Reason::ContentHashMismatch => "content-hash-mismatch",
            Reason::UnsupportedContentHash => "unsupported-content-hash",
            Reason::UnsupportedAlgorithm => "unsupported-algorithm",
            Reason::SignerMismatch => "signer-mismatch",
            Reason::HighS => "high-s",
            Reason::DoesNotVerify => "does-not-verify",
        }
    }
}

/// The verdict of one verification. See the [module](self) documentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    outcome: Outcome,
    reason: Reason,
    algorithm: String,
    signer: Option<String>,
    /// The text answer after `valid: ` / `invalid: `, without the line end.
    detail: String,
}

impl Verdict {
    /// A signature that verified: `signer_b64` is the key's `sig:signer` encoding.
    pub(crate) fn valid(algorithm: &str, signer_b64: String) -> Verdict {
        Verdict {
            outcome: Outcome::Valid,
            reason: Reason::Verified,
            algorithm: algorithm.to_string(),
            detail: format!("signed by {signer_b64} (algorithm {algorithm})"),
            signer: Some(signer_b64),
        }
    }

    /// A signature that did not, with the sentence the text answer gives.
    pub(crate) fn invalid(algorithm: &str, reason: Reason, sentence: String) -> Verdict {
        Verdict {
            outcome: Outcome::Invalid,
            reason,
            algorithm: algorithm.to_string(),
            signer: None,
            detail: sentence,
        }
    }

    /// Valid or invalid.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// `outcome() == Outcome::Valid`.
    pub fn is_valid(&self) -> bool {
        self.outcome == Outcome::Valid
    }

    /// Why.
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The signature-graph's `sig:algorithm`, as the graph writes it (also when this module
    /// does not verify it: then the reason is [`Reason::UnsupportedAlgorithm`]).
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// For a valid verdict, the verified public key in its `sig:signer` encoding (base64);
    /// `None` for an invalid one.
    pub fn signer(&self) -> Option<&str> {
        self.signer.as_deref()
    }

    /// The text answer's sentence after `valid: ` or `invalid: `.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// The `text/plain` answer of `urn:sign:verify`, one line with its line end:
    /// `valid: signed by <key> (algorithm <alg>)` or `invalid: <reason>`.
    pub fn render(&self) -> String {
        format!("{}: {}\n", self.outcome.as_str(), self.detail)
    }

    /// The verdict as one JSON object ([`MEDIA_VERDICT_JSON`]), its members in this order:
    /// `outcome` (`valid` or `invalid`), `reason` ([`Reason::as_str`]), `algorithm`,
    /// `signer` (a string, or `null` unless valid) and `text` ([`render`](Self::render)
    /// without its line end).
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"outcome":{},"reason":{},"algorithm":{},"signer":{},"text":{}}}"#,
            json_string(self.outcome.as_str()),
            json_string(self.reason.as_str()),
            json_string(&self.algorithm),
            self.signer
                .as_deref()
                .map_or("null".to_string(), json_string),
            json_string(self.render().trim_end_matches('\n')),
        )
    }
}

impl fmt::Display for Verdict {
    /// [`render`](Verdict::render) without its line end.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.outcome.as_str(), self.detail)
    }
}

/// Why [`crate::verify`] gave no verdict: the graph or a key is too malformed to verify with.
/// Its text is the endpoint's error after the `urn:sign:verify: ` prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError(pub(crate) String);

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for VerifyError {}

/// A JSON string literal (RFC 8259): quotes, backslashes and control characters escaped.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
