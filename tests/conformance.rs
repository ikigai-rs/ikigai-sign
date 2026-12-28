//! The module recipe as one test: `ikigai-conformance` walks the two endpoints
//! [`ikigai_sign::space`] binds and reports every violation at once.
//!
//! ## The keystore is a fixture — and it decides what is cacheable
//!
//! Neither endpoint is pure. `sign` reads the private key THROUGH the kernel
//! (`key=<uri>`, resolved with `inv.issue`) and `verify` reads the public key the
//! same way, and the kernel folds each sub-resolution's expiry and golden threads
//! into the result. So a signature is exactly as cacheable as the key it was made
//! with, and no more:
//!
//! - a key served UNDER A THREAD (an `ikigai-fs` cacheable mount names
//!   `urn:file:<path>`; a keystore that cuts on rotation) makes the signature
//!   cacheable under that same thread — a rotation cuts the key, and the cached
//!   signature goes with it ([`a_rotated_key_is_cut_and_the_signature_recomputes`]);
//! - a key served UNCACHEABLE (a secret resource that must hit the store every
//!   time) makes the signature uncacheable: every call recomputes, nothing is
//!   stale, and nothing is ever served from the cache
//!   ([`over_a_live_keystore_nothing_is_cached`]).
//!
//! The module marks both results `.cacheable()` and declares no thread of its own:
//! it holds no key material and has no rotation to watch, so the thread is the
//! keystore's to name and to cut. [`conforms`] walks the threaded keystore, where
//! the suite can hold `sign` and `verify` to a cache hit, byte-identical results
//! and a non-empty thread set; neither is declared `pure`, so an empty thread set
//! (a signature cached forever, surviving a key rotation) would be a finding.
//!
//! The walk covers the fixture too: the suite walks EVERYTHING the kernel binds,
//! the key resources included, so [`Key`] describes itself the way a module
//! endpoint must (a kebab-case id, a Source action, an output). A bare `Endpoint`
//! with the default `describe()` is reported as declaring no action — the first
//! run's third finding was exactly that, on the fixture.
//!
//! ## Fixtures
//!
//! The suite's minimal inputs (`x`, `urn:example:conformance`) are not a key IRI
//! or a signature-graph, so each action takes a [`Fixture`]: `sign` the private
//! key's IRI, `verify` a graph this file signs first plus the matching public key.
//! [`conforms`] runs once per algorithm — Ed25519 and ES256 — so the `text/turtle`
//! face is checked with BOTH `sig:signer` encodings (a raw key, an SPKI document).
//!
//! ## The `sig:` namespace
//!
//! The signature-graph's terms are defined in [`ikigai_sign::VOCABULARY_TTL`].
//! `Suite::vocabulary` checks every emitted term against that document.
//!
//! ## The space's name
//!
//! [`ikigai_sign::space`] is configuration-free (two stateless doors), so it names
//! itself [`ikigai_sign::SPACE_ID`], and SPACE-NAME holds it to that. The kernel the
//! walk runs on binds the keystore onto that space, which drops the name (core
//! 0.1.89): the claim is about the constructor, not the extended space.
//!
//! BODIES (0.12.0) compares each endpoint's `invoke` with its `invoke_body`, resolving in
//! the module's own space, so the suite is handed the SAME `Arc` the kernel was built from
//! (`Suite::body_space`). Over the threaded keystore it probes all four endpoints; over the
//! live one the answers are uncacheable and it reports each as unprobed, by design.
//!
//! BODY-INPUTS (0.12.0) compares every argument declared `reads_body` (`in` and `content`
//! on sign; `in`, `sig` and `content` on verify) inline, by reference, as a stored `b3:`
//! content id (the kernel's [`MemoryContentStore`], shared through
//! `Suite::body_input_store`) and as a one-shot attached body. One opt-out, under Ed25519
//! only: `sign` refuses a one-shot `in`, because an Ed25519 signature is two passes over
//! the message and the module will not hold it whole (ledger #2285) — the ES256 walk holds
//! `sign` to all four forms.
//!
//! Otherwise no opt-outs, and NAMES runs: both ids are kebab-case. DATATYPES (0.11.0) runs and is
//! clean: the `text/turtle` face writes only plain string literals, against `sig:` properties
//! whose range is `xsd:string`. FAILURES (0.11.0) runs too, and since 0.4.1 compares: both
//! actions state `over-budget` and `unknown` (ledger #2285). REQUIRED (0.8.0) runs too: each
//! required input (`in`, `key`, and `sig` on verify) dropped from a fixture call is refused
//! with a typed `MissingArgument`; under 0.6 these were untyped endpoint errors, and the
//! unit test `a_missing_required_input_is_a_typed_missing_argument` pins the fix.

use async_trait::async_trait;
use ikigai_conformance::{Check, Fixture, Report, Suite};
use ikigai_core::{
    ArgRef, Capability, Description, Endpoint, EndpointSpace, Exact, Invocation, Iri, Kernel,
    MemoryContentStore, ReprType, Representation, Request, Result as CoreResult, Verb,
};
use std::sync::{Arc, RwLock};

/// The endpoints `space()` binds, by description id.
const SIGN: &str = "sign";
const VERIFY: &str = "verify";
/// Ledger #4248: the bare signature and the public key's JWK and thumbprint.
const RAW: &str = "raw";
const JWK: &str = "jwk";
const THUMBPRINT: &str = "jwk-thumbprint";

/// Where the fixture binds the keypair.
const PRIVATE_IRI: &str = "urn:conformance:key:private";
const PUBLIC_IRI: &str = "urn:conformance:key:public";

/// The golden thread the threaded keystore names for each key and cuts on rotation.
/// Deliberately NOT the key's own IRI: the kernel already hangs every cacheable read
/// on the name it was read through, so a thread equal to that name is
/// indistinguishable from no thread at all, and conformance 0.6 reports it (CACHEABLE:
/// "no golden thread but its own name"). A keystore with a rotation names the
/// rotation.
const PRIVATE_THREAD: &str = "urn:conformance:keystore:rotation:private";
const PUBLIC_THREAD: &str = "urn:conformance:keystore:rotation:public";

/// The bytes every fired action signs or verifies.
const MESSAGE: &str = "conformance";

/// A keypair in the standard encodings the module consumes: PKCS8 private, SPKI
/// public, PEM. Fixed keys keep the walk deterministic and RNG-free.
struct Keypair {
    private: &'static str,
    public: &'static str,
    /// What the emitted graph's `sig:algorithm` must say.
    algorithm: &'static str,
}

/// `openssl genpkey -algorithm ed25519`.
const ED25519: Keypair = Keypair {
    private: "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIEIW/m80W4IrD82k3Mos0l4aeyfOkZMMZXqEYt6jpawc\n\
-----END PRIVATE KEY-----\n",
    public: "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAa9JuLzyLESJBF9LPZZ4RJk13iu5OhgKvLRQ3q0oQ4pE=\n\
-----END PUBLIC KEY-----\n",
    algorithm: "Ed25519",
};

/// A P-256 key from a fixed scalar — the algorithm the Secure Enclave speaks, here
/// as a software key exercising the same dispatch.
const ES256: Keypair = Keypair {
    private: "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBwcHBwcHBwcHBwcH\n\
BwcHBwcHBwcHBwcHBwcHBwcHBwehRANCAAQeGFMv1HVMAvMEHZx1zrM7g//YGsfO\n\
T+iCzLHJi8WJbqRsMRxOL/QN2Wo2U+bkVEXTLf5Ibs7XXHqQxqGIgcCj\n\
-----END PRIVATE KEY-----\n",
    public: "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHhhTL9R1TALzBB2cdc6zO4P/2BrH\n\
zk/ogsyxyYvFiW6kbDEcTi/0DdlqNlPm5FRF0y3+SG7O11x6kMahiIHAow==\n\
-----END PUBLIC KEY-----\n",
    algorithm: "ES256",
};

/// A key resource — what `urn:file:<pem>` or `urn:secret:<name>` is to the module:
/// key bytes behind an IRI, resolved through the kernel. `thread` is the golden
/// thread a keystore that can be rotated names (and cuts on rotation); `None` is a
/// live store that must be read every time, and serves the key uncacheable. The
/// PEM sits behind a lock so a test can rotate the key in place.
struct Key {
    id: &'static str,
    pem: Arc<RwLock<&'static str>>,
    thread: Option<&'static str>,
}

#[async_trait]
impl Endpoint for Key {
    async fn invoke(&self, _inv: &Invocation<'_>) -> CoreResult<Representation> {
        let pem = *self.pem.read().expect("key lock");
        let repr = Representation::new(
            ReprType::new("application/x-pem-file"),
            pem.as_bytes().to_vec(),
        );
        Ok(match self.thread {
            Some(thread) => repr.cacheable().depends_on(thread),
            None => repr,
        })
    }

    fn name(&self) -> &str {
        self.id
    }

    /// The suite walks this endpoint beside the module's, so it carries the same
    /// contract a module endpoint must: an id, a Source action, an output.
    fn describe(&self) -> Description {
        Description::new(self.id)
            .title("Conformance key resource")
            .summary("A PKCS8/SPKI key in PEM, served as a kernel resource for the walk.")
            .verb(Verb::Source)
            .output("application/x-pem-file")
    }
}

/// The kernel the walk runs on, and the handles the suite and the tests hold beside it.
struct Keystore {
    kernel: Kernel,
    /// The SAME `Arc` the kernel was built from: BODIES (0.12.0) compares each
    /// endpoint's `invoke` and `invoke_body` directly, resolving in that space, since
    /// both kernel methods dispatch `invoke_body`.
    space: Arc<EndpointSpace>,
    /// The kernel's content store, shared with the suite so BODY-INPUTS (0.12.0) can
    /// pass a `reads_body` argument as a stored `b3:` content id.
    store: Arc<MemoryContentStore>,
    /// The private key's PEM, so a test can rotate it in place.
    private: Arc<RwLock<&'static str>>,
    /// The keypair's algorithm, as `sig:algorithm` names it.
    algorithm: &'static str,
}

/// The module's space with one keypair bound as kernel resources. `threaded` selects
/// the keystore's kind (see the file docs): every key under a golden thread named
/// after its IRI, or every key live.
fn keystore(keys: &Keypair, threaded: bool) -> Keystore {
    let private = Arc::new(RwLock::new(keys.private));
    let thread = |name: &'static str| threaded.then_some(name);
    // The host names the fixture's private key for bare-byte signing, so the walk can
    // fire `raw`; `ikigai_sign::space()` names none (SPACE-NAME still checks that one).
    let space = ikigai_sign::space_with_raw_keys([PRIVATE_IRI])
        .bind(
            Exact::new(PRIVATE_IRI),
            Key {
                id: "key-private",
                pem: Arc::clone(&private),
                thread: thread(PRIVATE_THREAD),
            },
        )
        .bind(
            Exact::new(PUBLIC_IRI),
            Key {
                id: "key-public",
                pem: Arc::new(RwLock::new(keys.public)),
                thread: thread(PUBLIC_THREAD),
            },
        );
    let space = Arc::new(space);
    let store = Arc::new(MemoryContentStore::new(1024 * 1024));
    let kernel = Kernel::new(space.clone()).with_content_store(store.clone());
    Keystore {
        kernel,
        space,
        store,
        private,
        algorithm: keys.algorithm,
    }
}

fn sign_request(message: &str) -> Request {
    Request::new(Verb::Source, Iri::parse("urn:sign:sign").unwrap())
        .with_arg("in", ArgRef::Inline(message.as_bytes().to_vec()))
        .with_arg("key", ArgRef::Inline(PRIVATE_IRI.as_bytes().to_vec()))
}

fn verify_request(message: &str, graph: &str) -> Request {
    Request::new(Verb::Source, Iri::parse("urn:sign:verify").unwrap())
        .with_arg("in", ArgRef::Inline(message.as_bytes().to_vec()))
        .with_arg("sig", ArgRef::Inline(graph.as_bytes().to_vec()))
        .with_arg("key", ArgRef::Inline(PUBLIC_IRI.as_bytes().to_vec()))
}

fn public_key_request(endpoint: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(endpoint).unwrap())
        .with_arg("key", ArgRef::Inline(PUBLIC_IRI.as_bytes().to_vec()))
}

/// The capability a signer holds: `urn:cap:sign` and nothing else.
fn signer() -> Capability {
    Capability::scoped([ikigai_sign::CAP_SIGN])
}

fn issue(kernel: &Kernel, request: Request, capability: &Capability) -> Representation {
    futures::executor::block_on(kernel.issue(request, capability))
        .unwrap_or_else(|e| panic!("resolution failed: {e}"))
}

/// Sign `message` through the kernel under the signer's capability, returning the
/// signature-graph Turtle.
fn sign(kernel: &Kernel, message: &str) -> String {
    String::from_utf8(issue(kernel, sign_request(message), &signer()).bytes).unwrap()
}

/// The suite, configured for this module (see the file docs for why each line):
/// the module's vocabulary, its self-named space, the walked kernel's own space for
/// BODIES and its content store for BODY-INPUTS, and one fixture per action.
fn suite(graph: &str, keystore: &Keystore) -> Suite {
    let suite = Suite::new();
    // Ed25519 signs in two passes over the message (RFC 8032: once for the nonce, once
    // for the challenge), so `sign` refuses a one-shot attached `in` with a typed
    // InvalidArgument naming `urn:stream:spill`, rather than holding the message whole
    // (ledger #2285; the unit test `ed25519_refuses_a_one_shot_body_and_names_spill`
    // pins it). ES256 reads once, and its walk holds `sign` to all four input forms.
    let suite = if keystore.algorithm == ED25519.algorithm {
        suite.opt_out_check(
            SIGN,
            Check::BodyInputs,
            "an Ed25519 key signs in two passes over the message, so a one-shot attached \
             `in` is refused (typed InvalidArgument naming urn:stream:spill) rather than \
             held whole; the ES256 walk compares all four forms",
        )
    } else {
        suite
    };
    suite
        .body_space(Arc::clone(&keystore.space))
        .body_input_store(Arc::clone(&keystore.store))
        .vocabulary(ikigai_sign::VOCABULARY_TTL)
        // `space()` is configuration-free, so it claims `urn:iki:space:sign`. The
        // walked kernel is anonymous: the keystore binds onto it, which drops the name.
        .self_named_space("sign", ikigai_sign::space)
        .fixture(
            Fixture::new(SIGN, Verb::Source)
                .arg("in", MESSAGE)
                .arg("key", PRIVATE_IRI),
        )
        .fixture(
            Fixture::new(VERIFY, Verb::Source)
                .arg("in", MESSAGE)
                .arg("sig", graph)
                .arg("key", PUBLIC_IRI),
        )
        .fixture(
            Fixture::new(RAW, Verb::Source)
                .arg("in", MESSAGE)
                .arg("key", PRIVATE_IRI),
        )
        .fixture(Fixture::new(JWK, Verb::Source).arg("key", PUBLIC_IRI))
        .fixture(Fixture::new(THUMBPRINT, Verb::Source).arg("key", PUBLIC_IRI))
}

/// The walk saw the five module endpoints and the two fixture keys, one Source
/// action each, and skipped no check. A third module endpoint bound without a line
/// here would be held to a weaker standard; a declared id that binds nothing is a
/// stale list.
fn assert_shape(report: &Report) {
    assert_eq!(
        report.endpoints, 7,
        "sign, verify, raw, jwk, jwk-thumbprint, key-private, key-public: {report}"
    );
    assert_eq!(report.actions, 7, "one Source action each: {report}");
    // Since 0.11.0 every check runs by default, DATATYPES and FAILURES included, and
    // since 0.12.0 BODIES and BODY-INPUTS: none may be skipped.
    assert_eq!(
        report.checks.skipped().collect::<Vec<_>>(),
        [] as [Check; 0],
        "every check runs: {report}"
    );
}

#[test]
fn conforms() {
    for keys in [&ED25519, &ES256] {
        let ks = keystore(keys, true);
        let Keystore { kernel, .. } = &ks;
        let graph = sign(kernel, MESSAGE);
        assert!(
            graph.contains(&format!("sig:algorithm \"{}\"", keys.algorithm)),
            "{graph}"
        );
        let report = suite(&graph, &ks)
            .cacheable(SIGN)
            .cacheable(VERIFY)
            .cacheable(RAW)
            .cacheable(JWK)
            .cacheable(THUMBPRINT)
            .run_blocking(kernel);
        // Printed even when clean (`--nocapture`): the report is the record.
        eprintln!("[{} keystore]\n{report}", keys.algorithm);
        assert!(report.is_clean(), "{}: {report}", keys.algorithm);
        assert_shape(&report);
        // Over the threaded keystore every answer is cacheable, so BODIES (0.12.0) compares
        // all four endpoints' `invoke` and `invoke_body` and holds each to `OverBudget` one
        // byte short: nothing is left unprobed.
        assert!(
            report.unprobed.is_empty(),
            "{}: nothing unprobed: {report}",
            keys.algorithm
        );
        // BODY-INPUTS compared every `reads_body` input by reference, as stored content and
        // as a one-shot attached body: five inputs, three transports each, less `sign`'s two
        // under Ed25519 (opted out, see `suite`). Under ES256 that includes a one-shot `in`.
        let compared: Vec<(&str, &str, &str)> = report
            .declared
            .evidence
            .body_inputs
            .iter()
            .map(|c| (c.endpoint.as_str(), c.input.as_str(), c.transport.as_str()))
            .collect();
        let expected = if keys.algorithm == ED25519.algorithm {
            9
        } else {
            15
        };
        assert_eq!(compared.len(), expected, "{}: {report}", keys.algorithm);
        if keys.algorithm == ES256.algorithm {
            assert!(
                compared.contains(&(SIGN, "in", "one-shot attached body")),
                "{compared:?}"
            );
        }
    }
    assert_eq!(
        ikigai_core::space_iri("sign").as_str(),
        ikigai_sign::SPACE_ID
    );
}

/// The other keystore: keys served uncacheable, as a secret backend that must hit
/// its store on every read would serve them. The module still says `.cacheable()`,
/// and the kernel hands the results back uncacheable — the effective expiry is the
/// key's. Undeclared, that is correct and the walk is clean (nothing stale can be
/// served); DECLARED, the suite reports the downgrade on both endpoints, which is
/// the only way the ~2000× incident becomes visible — the types are identical
/// either way.
#[test]
fn over_a_live_keystore_nothing_is_cached() {
    let ks = keystore(&ED25519, false);
    let Keystore { kernel, .. } = &ks;
    let graph = sign(kernel, MESSAGE);

    let report = suite(&graph, &ks).run_blocking(kernel);
    eprintln!("[live keystore, undeclared]\n{report}");
    assert!(report.is_clean(), "{report}");
    assert_shape(&report);
    // Over a live keystore every answer is uncacheable, and two independent calls of a
    // volatile answer cannot establish that `invoke` and `invoke_body` agree: BODIES says
    // so for each endpoint (`conforms` is where it compares), and nothing else is unprobed.
    let unprobed: Vec<(&str, Check)> = report
        .unprobed
        .iter()
        .map(|u| (u.endpoint.as_str(), u.check))
        .collect();
    assert_eq!(
        unprobed,
        [
            SIGN,
            VERIFY,
            RAW,
            JWK,
            THUMBPRINT,
            "key-private",
            "key-public"
        ]
        .map(|e| (e, Check::Bodies)),
        "{report}"
    );
    assert!(
        !kernel.is_cached(&sign_request(MESSAGE), &signer()),
        "a signature over an uncacheable key is not cached"
    );

    let report = suite(&graph, &ks)
        .cacheable(SIGN)
        .cacheable(VERIFY)
        .run_blocking(kernel);
    eprintln!("[live keystore, declared cacheable]\n{report}");
    let downgraded: Vec<&str> = report
        .of(Check::Cacheable)
        .map(|f| f.endpoint.as_str())
        .collect();
    assert_eq!(downgraded, [SIGN, VERIFY], "{report}");
    for finding in report.of(Check::Cacheable) {
        assert!(
            finding.detail.contains("declared cacheable"),
            "the finding names the declaration: {finding}"
        );
    }
    assert_eq!(report.findings.len(), 2, "and nothing else: {report}");
}

/// The half the suite cannot see: the thread a signature inherits is a name the
/// KEYSTORE cuts. This module has no watcher and no key material, so after a
/// rotation with no cut the cached signature — made with the old key — is served;
/// the keystore cutting the thread it declared (its rotation thread) is what
/// recomputes it. The rotation swaps algorithms so the recomputation is visible in
/// the bytes: a deterministic re-sign under the SAME key would be byte-identical
/// to the stale one, and prove nothing.
#[test]
fn a_rotated_key_is_cut_and_the_signature_recomputes() {
    let Keystore {
        kernel, private, ..
    } = keystore(&ED25519, true);

    let first = sign(&kernel, MESSAGE);
    assert!(first.contains("sig:algorithm \"Ed25519\""), "{first}");
    assert!(
        kernel.is_cached(&sign_request(MESSAGE), &signer()),
        "over a threaded key the signature is cached"
    );

    // The operator rotates the key in the store. Nothing in this module notices.
    *private.write().expect("key lock") = ES256.private;
    let stale = sign(&kernel, MESSAGE);
    assert_eq!(
        stale, first,
        "no watcher here: a rotation with no cut is served from the cache"
    );

    // The keystore cuts the thread it named — the key's rotation — and the signature
    // that depended on it goes with it.
    kernel.cut(PRIVATE_THREAD);
    let fresh = sign(&kernel, MESSAGE);
    assert!(
        fresh.contains("sig:algorithm \"ES256\""),
        "recomputed with the rotated key after the cut: {fresh}"
    );
    assert_ne!(fresh, first);
}

/// What `ikigai-conformance` 0.1.0 does not check (its PENDING #11): a declared
/// output that is not an RDF face is never compared with what the action serves.
/// Read by hand, then pinned: `sign` declares and serves `text/turtle`, `verify`
/// and `jwk-thumbprint` declare and serve `text/plain` (each with a `charset`
/// parameter the comparison ignores), `raw` `application/octet-stream` and `jwk`
/// `application/jwk+json`. Since ledger #5318 `verify` declares a second face,
/// `application/json`, served for `format=json`.
#[test]
fn declared_outputs_are_the_media_types_served() {
    let Keystore { kernel, .. } = keystore(&ED25519, true);
    let graph = sign(&kernel, MESSAGE);
    let served = [
        (
            "urn:sign:sign",
            issue(&kernel, sign_request(MESSAGE), &signer()),
        ),
        (
            "urn:sign:verify",
            issue(
                &kernel,
                verify_request(MESSAGE, &graph),
                &Capability::root(),
            ),
        ),
        (
            "urn:sign:verify",
            issue(
                &kernel,
                verify_request(MESSAGE, &graph)
                    .with_arg("format", ArgRef::Inline(b"json".to_vec())),
                &Capability::root(),
            ),
        ),
        (
            "urn:sign:raw",
            issue(
                &kernel,
                Request::new(Verb::Source, Iri::parse("urn:sign:raw").unwrap())
                    .with_arg("in", ArgRef::Inline(MESSAGE.as_bytes().to_vec()))
                    .with_arg("key", ArgRef::Inline(PRIVATE_IRI.as_bytes().to_vec())),
                &Capability::scoped([ikigai_sign::CAP_SIGN_RAW]),
            ),
        ),
        (
            "urn:sign:jwk",
            issue(
                &kernel,
                public_key_request("urn:sign:jwk"),
                &Capability::root(),
            ),
        ),
        (
            "urn:sign:jwk-thumbprint",
            issue(
                &kernel,
                public_key_request("urn:sign:jwk-thumbprint"),
                &Capability::root(),
            ),
        ),
    ];
    for (iri, repr) in served {
        let description = kernel
            .describe_pattern(iri)
            .unwrap_or_else(|| panic!("{iri} describes itself"));
        let got = ikigai_conformance::rdf::bare_media_type(&repr.repr_type.media_type);
        let declared: Vec<String> = description
            .outputs
            .iter()
            .map(|o| ikigai_conformance::rdf::bare_media_type(o))
            .collect();
        assert!(
            declared.contains(&got),
            "{iri} served `{got}`, declared only {declared:?}"
        );
        let faces = if iri == "urn:sign:verify" { 2 } else { 1 };
        assert_eq!(declared.len(), faces, "{iri} declares {faces} face(s)");
    }
}
