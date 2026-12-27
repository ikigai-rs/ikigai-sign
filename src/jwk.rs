//! The public half of a key as a JSON Web Key, and its JWK Thumbprint: what a JWS header
//! (`jwk`), a DPoP proof (RFC 9449) and an HTTP Message Signature key directory carry.
//!
//! - **Ed25519** is an `OKP` key (RFC 8037 §2): `{"crv":"Ed25519","kty":"OKP","x":…}`, `x`
//!   the 32-byte public key in base64url.
//! - **P-256** is an `EC` key (RFC 7518 §6.2.1): `{"crv":"P-256","kty":"EC","x":…,"y":…}`,
//!   `x` and `y` the 32-byte affine coordinates in base64url.
//! - The **thumbprint** (RFC 7638) is base64url of the SHA-256 of the JWK's required members,
//!   in lexicographic order, with no whitespace.
//!
//! A [`PublicJwk`] is built from a public key only and has nowhere to hold a private one, so
//! no private member (`d`) can appear in what it writes. [`PublicJwk::to_json`] writes exactly
//! the required members, in the order RFC 7638 hashes them: the JWK and the thumbprint's input
//! are the same string.
//!
//! The key arithmetic is the libraries' (`ed25519-dalek` reads the SPKI document, `p256`
//! decompresses the point); the JWK and thumbprint encodings are written here, on `base64`
//! and `sha2`, and pinned by the RFCs' own examples (`src/tests.rs`, `jwk_*`).
//!
//! ```
//! use ikigai_sign::jwk::PublicJwk;
//!
//! // RFC 8037 appendix A.2: the public key of the RFC 8032 test 1 key, as SPKI PEM.
//! let pem = "-----BEGIN PUBLIC KEY-----\n\
//!            MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n\
//!            -----END PUBLIC KEY-----\n";
//! let jwk = PublicJwk::from_spki(pem.as_bytes()).unwrap();
//! assert_eq!(
//!     jwk.to_json(),
//!     r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
//! );
//! assert_eq!((jwk.kty(), jwk.crv(), jwk.alg()), ("OKP", "Ed25519", "EdDSA"));
//! assert_eq!(jwk.y(), None);
//! // RFC 8037 appendix A.3.
//! assert_eq!(jwk.thumbprint(), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
//! assert!(!jwk.to_json().contains("\"d\""));
//! // Its `Debug` is the JWK: public values only.
//! assert_eq!(format!("{jwk:?}"), format!("PublicJwk({})", jwk.to_json()));
//! ```

use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::fmt;

/// base64url without padding, as JOSE writes every binary member (RFC 7515 §2).
const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The media type of a single JWK (RFC 7517 §8.5).
///
/// ```
/// assert_eq!(ikigai_sign::jwk::MEDIA_JWK, "application/jwk+json");
/// ```
pub const MEDIA_JWK: &str = "application/jwk+json";

/// The public half of an Ed25519 or P-256 key, as a JWK. It holds public values only.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicJwk {
    key: Public,
}

#[derive(Clone, PartialEq, Eq)]
enum Public {
    /// Ed25519: the 32-byte public key.
    Okp([u8; 32]),
    /// P-256: the affine coordinates, 32 bytes each.
    Ec([u8; 32], [u8; 32]),
}

impl PublicJwk {
    /// Read an SPKI public key, PEM or DER, Ed25519 or P-256: what `openssl pkey -pubout`
    /// writes and what `urn:sign:verify` reads.
    ///
    /// ```
    /// use ikigai_sign::jwk::PublicJwk;
    ///
    /// // RFC 7515 appendix A.3's P-256 key, as SPKI PEM.
    /// let pem = "-----BEGIN PUBLIC KEY-----\n\
    ///            MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV7\n\
    ///            6e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMohYjlrQ==\n\
    ///            -----END PUBLIC KEY-----\n";
    /// let jwk = PublicJwk::from_spki(pem.as_bytes()).unwrap();
    /// assert_eq!((jwk.kty(), jwk.crv(), jwk.alg()), ("EC", "P-256", "ES256"));
    /// assert_eq!(jwk.x(), "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU");
    /// assert_eq!(jwk.y(), Some("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".to_string()));
    /// // Each coordinate is 32 bytes: 43 base64url characters, no padding.
    /// assert_eq!(jwk.x().len(), 43);
    /// ```
    pub fn from_spki(bytes: &[u8]) -> Result<PublicJwk, JwkError> {
        if let Ok(k) = crate::ed25519_public(bytes) {
            return Ok(PublicJwk::ed25519(&k));
        }
        if let Ok(k) = crate::p256_public(bytes) {
            return Ok(PublicJwk::p256(&k));
        }
        Err(JwkError(match crate::name_public_key(bytes) {
            Some(kind) => format!(
                "not an Ed25519 or P-256 public key: it is {kind} key, which has no JWK \
                 form here"
            ),
            None if looks_private(bytes) => "not a public key: this is a private key; give \
                 the SPKI public key (`openssl pkey -pubout` writes it)"
                .to_string(),
            None => "not an SPKI Ed25519 or P-256 public key (PEM or DER)".to_string(),
        }))
    }

    /// The JWK of an Ed25519 public key.
    pub fn ed25519(key: &ed25519_dalek::VerifyingKey) -> PublicJwk {
        PublicJwk {
            key: Public::Okp(key.to_bytes()),
        }
    }

    /// The JWK of a P-256 public key.
    pub fn p256(key: &p256::ecdsa::VerifyingKey) -> PublicJwk {
        // SEC1 uncompressed: `0x04 || x || y`, 65 bytes for every P-256 verifying key (the
        // identity, the one point without coordinates, is never a verifying key).
        let point = key.to_encoded_point(false);
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        x.copy_from_slice(&point.as_bytes()[1..33]);
        y.copy_from_slice(&point.as_bytes()[33..65]);
        PublicJwk {
            key: Public::Ec(x, y),
        }
    }

    /// The key type: `OKP` (Ed25519) or `EC` (P-256).
    pub fn kty(&self) -> &'static str {
        match self.key {
            Public::Okp(_) => "OKP",
            Public::Ec(..) => "EC",
        }
    }

    /// The curve: `Ed25519` or `P-256`.
    pub fn crv(&self) -> &'static str {
        match self.key {
            Public::Okp(_) => "Ed25519",
            Public::Ec(..) => "P-256",
        }
    }

    /// The JWS algorithm this key signs with: `EdDSA` (RFC 8037 §3.1) or `ES256` (RFC 7518
    /// §3.4). Not written into the JWK, whose members are the required ones only.
    pub fn alg(&self) -> &'static str {
        match self.key {
            Public::Okp(_) => "EdDSA",
            Public::Ec(..) => "ES256",
        }
    }

    /// The `x` member, base64url.
    pub fn x(&self) -> String {
        match &self.key {
            Public::Okp(x) | Public::Ec(x, _) => B64URL.encode(x),
        }
    }

    /// The `y` member, base64url; `None` for an `OKP` key, which has none.
    pub fn y(&self) -> Option<String> {
        match &self.key {
            Public::Okp(_) => None,
            Public::Ec(_, y) => Some(B64URL.encode(y)),
        }
    }

    /// The JWK as JSON: the required members only, in lexicographic order with no
    /// whitespace, which is also the RFC 7638 thumbprint input. Every value is base64url or
    /// a fixed name, so nothing needs escaping.
    pub fn to_json(&self) -> String {
        let (crv, kty, x) = (self.crv(), self.kty(), self.x());
        match self.y() {
            None => format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}"}}"#),
            Some(y) => format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#),
        }
    }

    /// The RFC 7638 JWK Thumbprint under SHA-256, base64url (43 characters).
    pub fn thumbprint(&self) -> String {
        B64URL.encode(self.thumbprint_sha256())
    }

    /// The RFC 7638 JWK Thumbprint under SHA-256, as its 32 bytes.
    pub fn thumbprint_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.to_json().as_bytes()).into()
    }
}

/// Public values only, so the JWK itself is the useful `Debug`.
impl fmt::Debug for PublicJwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicJwk({})", self.to_json())
    }
}

/// Whether `bytes` are PEM labeled as a private key (`PRIVATE KEY`, `EC PRIVATE KEY`), so the
/// refusal can say so. The key is not parsed, and none of it is echoed.
fn looks_private(bytes: &[u8]) -> bool {
    crate::as_pem(bytes).is_some_and(|pem| pem.contains("PRIVATE KEY-----"))
}

/// Why a key could not be exported as a JWK. The message starts `not ` and says what was
/// expected; it never carries key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwkError(String);

impl fmt::Display for JwkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JwkError {}
