//! Bare signatures and JWK export (ledger #4248), through the kernel, against the RFCs'
//! published vectors.
//!
//! Every key here is a published test key, never a generated or a live one:
//!
//! - **Ed25519**: RFC 8037 appendix A.1 (the RFC 8032 section 7.1 test 1 key), with its JWK
//!   (A.2), thumbprint (A.3) and the signature over a JWS signing input (A.4).
//! - **P-256**: RFC 7515 appendix A.3, with its JWK and its published ES256 signature.
//! - **P-256 thumbprint**: the DPoP proof key of RFC 9449 section 4.2 (Figure 4) and the `jkt`
//!   it gives in section 6.1 (Figure 9).
//!
//! The PKCS8 and SPKI documents are built from the RFCs' raw key bytes by the signature
//! libraries' own encoders, not written by hand.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, EndpointSpace, Error as CoreError, Exact, FnEndpoint, Iri, Kernel,
    ReprType, Representation, Request, Verb,
};
use ikigai_sign::jwk::PublicJwk;
use ikigai_sign::{CAP_SIGN, CAP_SIGN_RAW, RAW_SIGNATURE_LEN};
use p256::ecdsa::signature::Verifier as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// RFC 8037 A.1 `d` and A.2 `x`.
const RFC8037_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
/// RFC 8037 A.3.
const RFC8037_THUMBPRINT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
/// RFC 8037 A.4: the JWS signing input and its Ed25519 signature.
const RFC8037_INPUT: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
const RFC8037_SIGNATURE: &str =
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

/// RFC 7515 A.3: the P-256 key, the JWS signing input and the published signature `R || S`.
const RFC7515_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const RFC7515_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
const RFC7515_D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
const RFC7515_INPUT: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
const RFC7515_SIGNATURE: &str =
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

/// RFC 9449 Figure 4's DPoP key, and Figure 9's `jkt` for it.
const RFC9449_X: &str = "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs";
const RFC9449_Y: &str = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA";
const RFC9449_JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

const ED_PRIVATE: &str = "urn:test:key:ed25519:private";
const ED_PUBLIC: &str = "urn:test:key:ed25519:public";
const EC_PRIVATE: &str = "urn:test:key:p256:private";
const EC_PUBLIC: &str = "urn:test:key:p256:public";
/// A private key the host did NOT name for bare-byte signing.
const UNNAMED: &str = "urn:test:key:ed25519:unnamed";

fn b64url(s: &str) -> Vec<u8> {
    B64URL.decode(s).expect("published base64url")
}

fn ed25519_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&b64url(RFC8037_D).try_into().unwrap())
}

fn p256_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&b64url(RFC7515_D)).unwrap()
}

/// A P-256 public key from a JWK's published coordinates.
fn p256_public(x: &str, y: &str) -> p256::ecdsa::VerifyingKey {
    let point = p256::EncodedPoint::from_affine_coordinates(
        b64url(x).as_slice().into(),
        b64url(y).as_slice().into(),
        false,
    );
    p256::ecdsa::VerifyingKey::from_encoded_point(&point).unwrap()
}

fn spki_der(key: &p256::ecdsa::VerifyingKey) -> Vec<u8> {
    use p256::pkcs8::EncodePublicKey as _;
    key.to_public_key_der().unwrap().as_bytes().to_vec()
}

/// The keys as the documents a keystore serves.
struct Pems {
    ed_private: String,
    ed_public: String,
    ec_private: String,
    ec_public: String,
}

fn pems() -> Pems {
    use p256::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
    let ed = ed25519_key();
    let ec = p256_key();
    Pems {
        ed_private: ed.to_pkcs8_pem(Default::default()).unwrap().to_string(),
        ed_public: ed
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap(),
        ec_private: ec.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
        ec_public: ec
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap(),
    }
}

/// A kernel over `space` with the four keys and an unnamed private key bound as resources.
/// Every read of a key is counted, so a test can prove a refusal read none.
struct Host {
    kernel: Kernel,
    reads: Arc<AtomicUsize>,
}

fn host(space: EndpointSpace) -> Host {
    let p = pems();
    let reads = Arc::new(AtomicUsize::new(0));
    let key = |pem: String| {
        let reads = Arc::clone(&reads);
        FnEndpoint::new("key", move |_| {
            reads.fetch_add(1, Ordering::SeqCst);
            Ok(Representation::new(
                ReprType::new("application/x-pem-file"),
                pem.clone().into_bytes(),
            ))
        })
    };
    let space = space
        .bind(Exact::new(ED_PRIVATE), key(p.ed_private.clone()))
        .bind(Exact::new(ED_PUBLIC), key(p.ed_public))
        .bind(Exact::new(EC_PRIVATE), key(p.ec_private))
        .bind(Exact::new(EC_PUBLIC), key(p.ec_public))
        .bind(Exact::new(UNNAMED), key(p.ed_private));
    Host {
        kernel: Kernel::new(Arc::new(space)),
        reads,
    }
}

/// The host this file mostly uses: the two private keys named for bare-byte signing.
fn named_host() -> Host {
    host(ikigai_sign::space_with_raw_keys([ED_PRIVATE, EC_PRIVATE]))
}

fn raw_request(message: &[u8], key: &str) -> Request {
    Request::new(Verb::Source, Iri::parse("urn:sign:raw").unwrap())
        .with_arg("in", ArgRef::Inline(message.to_vec()))
        .with_arg("key", ArgRef::Inline(key.as_bytes().to_vec()))
}

fn key_request(endpoint: &str, key: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(endpoint).unwrap())
        .with_arg("key", ArgRef::Inline(key.as_bytes().to_vec()))
}

fn raw_cap() -> Capability {
    Capability::scoped([CAP_SIGN_RAW])
}

fn sign_raw(host: &Host, message: &[u8], key: &str) -> Vec<u8> {
    block_on(host.kernel.issue(raw_request(message, key), &raw_cap()))
        .unwrap_or_else(|e| panic!("urn:sign:raw: {e}"))
        .bytes
}

fn text(host: &Host, endpoint: &str, key: &str) -> String {
    let repr = block_on(host.kernel.issue(
        key_request(endpoint, key),
        &Capability::scoped([] as [&str; 0]),
    ))
    .unwrap_or_else(|e| panic!("{endpoint}: {e}"));
    String::from_utf8(repr.bytes).unwrap()
}

// ---- Ed25519: RFC 8037 appendix A ------------------------------------------------------

#[test]
fn rfc8037_a2_jwk_and_a3_thumbprint() {
    let host = named_host();
    let jwk: serde_json::Value =
        serde_json::from_str(&text(&host, "urn:sign:jwk", ED_PUBLIC)).unwrap();
    // A.2's members, exactly.
    assert_eq!(
        jwk,
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": RFC8037_X})
    );
    assert_eq!(
        text(&host, "urn:sign:jwk-thumbprint", ED_PUBLIC),
        RFC8037_THUMBPRINT
    );
}

#[test]
fn rfc8037_a4_bare_ed25519_signature_is_the_published_one() {
    let host = named_host();
    let signature = sign_raw(&host, RFC8037_INPUT.as_bytes(), ED_PRIVATE);
    assert_eq!(signature.len(), RAW_SIGNATURE_LEN);
    assert_eq!(signature, b64url(RFC8037_SIGNATURE));
    assert_eq!(B64URL.encode(&signature), RFC8037_SIGNATURE);
}

// ---- ES256: RFC 7515 appendix A.3 ------------------------------------------------------

#[test]
fn rfc7515_a3_jwk_members_are_the_published_ones() {
    let host = named_host();
    let jwk: serde_json::Value =
        serde_json::from_str(&text(&host, "urn:sign:jwk", EC_PUBLIC)).unwrap();
    assert_eq!(
        jwk,
        serde_json::json!({"kty": "EC", "crv": "P-256", "x": RFC7515_X, "y": RFC7515_Y})
    );
}

/// The published signature verifies against the key read back from OUR JWK, so the JWK
/// carries the right coordinates for a verifier that has nothing else.
#[test]
fn rfc7515_a3_published_es256_signature_verifies_against_our_jwk() {
    let host = named_host();
    let jwk: serde_json::Value =
        serde_json::from_str(&text(&host, "urn:sign:jwk", EC_PUBLIC)).unwrap();
    let key = p256_public(jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap());
    let published = p256::ecdsa::Signature::from_slice(&b64url(RFC7515_SIGNATURE)).unwrap();
    key.verify(RFC7515_INPUT.as_bytes(), &published)
        .expect("RFC 7515 A.3's signature verifies");
    // And a tampered input does not.
    assert!(key.verify(b"eyJhbGciOiJFUzI1NiJ9.e30", &published).is_err());
}

/// One of our own: a bare ES256 signature of the same input under the same published key is
/// `r || s`, 64 bytes, low-S, verifies against the RFC's coordinates, and is the very
/// `sig:value` `urn:sign:sign` writes for the same bytes and key.
#[test]
fn our_es256_signature_is_r_s_low_s_and_verifies() {
    let host = named_host();
    let ours = sign_raw(&host, RFC7515_INPUT.as_bytes(), EC_PRIVATE);
    assert_eq!(ours.len(), RAW_SIGNATURE_LEN);
    let signature = p256::ecdsa::Signature::from_slice(&ours).unwrap();
    assert!(signature.normalize_s().is_none(), "emitted low-S");
    p256_public(RFC7515_X, RFC7515_Y)
        .verify(RFC7515_INPUT.as_bytes(), &signature)
        .expect("our signature verifies against the published key");
    // Deterministic (RFC 6979): the same bytes and key, the same signature.
    assert_eq!(sign_raw(&host, RFC7515_INPUT.as_bytes(), EC_PRIVATE), ours);

    let graph = block_on(
        host.kernel.issue(
            Request::new(Verb::Source, Iri::parse("urn:sign:sign").unwrap())
                .with_arg("in", ArgRef::Inline(RFC7515_INPUT.as_bytes().to_vec()))
                .with_arg("key", ArgRef::Inline(EC_PRIVATE.as_bytes().to_vec())),
            &Capability::scoped([CAP_SIGN]),
        ),
    )
    .unwrap();
    let graph = String::from_utf8(graph.bytes).unwrap();
    let value = base64::engine::general_purpose::STANDARD.encode(&ours);
    assert!(graph.contains(&format!("sig:value \"{value}\"")), "{graph}");
}

#[test]
fn our_ed25519_signature_matches_the_graphs_sig_value() {
    let host = named_host();
    let ours = sign_raw(&host, b"message", ED_PRIVATE);
    let graph = block_on(
        host.kernel.issue(
            Request::new(Verb::Source, Iri::parse("urn:sign:sign").unwrap())
                .with_arg("in", ArgRef::Inline(b"message".to_vec()))
                .with_arg("key", ArgRef::Inline(ED_PRIVATE.as_bytes().to_vec())),
            &Capability::scoped([CAP_SIGN]),
        ),
    )
    .unwrap();
    let graph = String::from_utf8(graph.bytes).unwrap();
    let value = base64::engine::general_purpose::STANDARD.encode(&ours);
    assert!(graph.contains(&format!("sig:value \"{value}\"")), "{graph}");
}

// ---- Thumbprints ------------------------------------------------------------------------

#[test]
fn rfc9449_dpop_key_thumbprint_is_the_published_jkt() {
    let jwk = PublicJwk::from_spki(&spki_der(&p256_public(RFC9449_X, RFC9449_Y))).unwrap();
    assert_eq!(
        (jwk.x(), jwk.y().unwrap()),
        (RFC9449_X.into(), RFC9449_Y.into())
    );
    assert_eq!(jwk.thumbprint(), RFC9449_JKT);
    assert_eq!(B64URL.encode(jwk.thumbprint_sha256()), RFC9449_JKT);
}

// ---- No private member ------------------------------------------------------------------

/// Whatever key a JWK is made from, its members are exactly the public ones: no `d`, and
/// nothing else that could carry one.
#[test]
fn no_jwk_carries_a_private_member() {
    let host = named_host();
    for (key, members) in [
        (ED_PUBLIC, vec!["crv", "kty", "x"]),
        (EC_PUBLIC, vec!["crv", "kty", "x", "y"]),
    ] {
        let json = text(&host, "urn:sign:jwk", key);
        let jwk: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert!(!jwk.contains_key("d"), "{json}");
        assert_eq!(jwk.keys().collect::<Vec<_>>(), members, "{json}");
        // The canonical form is also the RFC 7638 input: no whitespace, sorted members.
        assert!(!json.contains(' '), "{json}");
        // The private scalar is nowhere in it, in either encoding.
        let d = if key == ED_PUBLIC {
            RFC8037_D
        } else {
            RFC7515_D
        };
        assert!(!json.contains(d), "{json}");
    }
}

/// A private key handed to the JWK endpoints is refused, saying so, and the refusal carries
/// none of the key: not its PEM body, not its scalar.
#[test]
fn a_private_key_is_refused_by_the_jwk_endpoints_without_echoing_it() {
    let host = named_host();
    let p = pems();
    for (endpoint, key, pem, d) in [
        ("urn:sign:jwk", ED_PRIVATE, &p.ed_private, RFC8037_D),
        (
            "urn:sign:jwk-thumbprint",
            EC_PRIVATE,
            &p.ec_private,
            RFC7515_D,
        ),
    ] {
        let err = block_on(host.kernel.issue(
            key_request(endpoint, key),
            &Capability::scoped([] as [&str; 0]),
        ))
        .expect_err("a private key has no public JWK here");
        let message = format!("{err} {err:?}");
        assert!(message.contains("not a public key"), "{message}");
        assert!(message.contains("SPKI public key"), "{message}");
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        for line in pem.lines().filter(|l| !l.starts_with("-----")) {
            assert!(!message.contains(line), "echoes key material: {message}");
        }
        assert!(
            !message.contains(&body) && !message.contains(d),
            "{message}"
        );
    }
}

// ---- Who may sign bare bytes ------------------------------------------------------------

/// Holding `urn:cap:sign` (or nothing) signs no bare bytes, and the refusal comes before
/// any key is read.
#[test]
fn a_caller_without_the_raw_capability_is_denied_before_any_key_is_read() {
    let host = named_host();
    for capability in [
        Capability::scoped([CAP_SIGN]),
        Capability::scoped([] as [&str; 0]),
    ] {
        let err = block_on(
            host.kernel
                .issue(raw_request(b"m", ED_PRIVATE), &capability),
        )
        .expect_err("no bare signature without urn:cap:sign:raw");
        assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
        assert!(format!("{err}").contains(CAP_SIGN_RAW), "{err}");
    }
    assert_eq!(host.reads.load(Ordering::SeqCst), 0, "no key was read");
}

/// The capability alone is not enough: a key the host did not name is refused, before it
/// is read, and so is another spelling of a named one.
#[test]
fn a_key_the_host_did_not_name_is_refused_before_it_is_read() {
    let host = named_host();
    for key in [
        UNNAMED,
        "URN:test:key:ed25519:private",
        "urn:test:key:ed25519:private#x",
    ] {
        let err = block_on(host.kernel.issue(raw_request(b"m", key), &raw_cap()))
            .expect_err("only a named key signs bare bytes");
        assert!(matches!(err, CoreError::Denied(_)), "{key}: {err:?}");
        let message = format!("{err}");
        assert!(message.contains("has not named the key"), "{message}");
        assert!(message.contains("space_with_raw_keys"), "{message}");
    }
    assert_eq!(host.reads.load(Ordering::SeqCst), 0, "no key was read");
    // The named key, under the same capability, signs.
    assert_eq!(sign_raw(&host, b"m", ED_PRIVATE).len(), RAW_SIGNATURE_LEN);
}

/// Until a host names a key, none signs bare bytes: `space()` names none, even for root.
#[test]
fn the_default_space_names_no_key() {
    let host = host(ikigai_sign::space());
    for key in [ED_PRIVATE, EC_PRIVATE] {
        let err = block_on(
            host.kernel
                .issue(raw_request(b"m", key), &Capability::root()),
        )
        .expect_err("space() names no key");
        assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
    }
    assert_eq!(host.reads.load(Ordering::SeqCst), 0);
    // The JWK endpoints are open and need no naming.
    assert_eq!(
        text(&host, "urn:sign:jwk-thumbprint", ED_PUBLIC),
        RFC8037_THUMBPRINT
    );
}

/// The raw endpoint declares exactly the capability it enforces; the JWK endpoints declare
/// none and enforce none (they answer under `Capability::scoped([] as [&str; 0])` above).
#[test]
fn the_endpoints_declare_what_they_enforce() {
    let host = named_host();
    let requires = |iri: &str| {
        host.kernel
            .describe_pattern(iri)
            .unwrap_or_else(|| panic!("{iri} describes itself"))
            .requires
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(requires("urn:sign:raw"), [CAP_SIGN_RAW]);
    assert_eq!(requires("urn:sign:sign"), [CAP_SIGN]);
    assert!(requires("urn:sign:jwk").is_empty());
    assert!(requires("urn:sign:jwk-thumbprint").is_empty());
}

/// The space naming keys is anonymous: it is not `space()`, so it does not claim its name.
#[test]
fn a_space_with_named_keys_does_not_claim_the_modules_name() {
    use ikigai_core::Space as _;
    assert_eq!(
        ikigai_sign::space().id().map(|i| i.to_string()),
        Some(ikigai_sign::SPACE_ID.to_string())
    );
    assert_eq!(ikigai_sign::space_with_raw_keys([ED_PRIVATE]).id(), None);
}
