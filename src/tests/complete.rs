//! Ledger #5318: the typed verdict, and `mode=complete`, which always does the signature
//! math. Work is COUNTED here (`VERIFICATIONS`, one per signature verification, two for the
//! hybrid), never timed.

use super::verdict::{algorithms, cases};
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Signature verifications `f` makes on this thread.
fn count<T>(f: impl FnOnce() -> T) -> (T, usize) {
    VERIFICATIONS.with(|c| c.set(0));
    let out = f();
    (out, VERIFICATIONS.with(|c| c.get()))
}

/// (name, graph, the key if any, the decoy).
type TimingCase = (&'static str, String, Option<Vec<u8>>, Vec<u8>);

/// The four cases the item names, for one algorithm: (name, graph, key, the decoy the mode
/// is given). The decoy is a key of the graph's algorithm that did not sign.
fn timing_cases(
    msg: &[u8],
    private: &str,
    public: &str,
    decoy: &str,
    foreign: &str,
) -> Vec<TimingCase> {
    let signer = AnySigner::parse(private.as_bytes()).unwrap();
    let graph = sign_to_graph(msg, &signer).unwrap();
    let v = parse_sig_graph(&graph).unwrap().value_b64;
    let wrong_value = parse_sig_graph(&sign_to_graph(b"something else", &signer).unwrap())
        .unwrap()
        .value_b64;
    let (pk, decoy, foreign) = (
        public.as_bytes().to_vec(),
        decoy.as_bytes().to_vec(),
        foreign.as_bytes().to_vec(),
    );
    vec![
        (
            "a known signer with a wrong value",
            graph.replace(&v, &wrong_value),
            Some(pk.clone()),
            decoy.clone(),
        ),
        // The trust check's unknown id: no key, the decoy for the graph's algorithm. The
        // graph names the candidate key as its signer, so the default returns at the
        // signer pre-check.
        ("an unknown signer", graph.clone(), None, decoy.clone()),
        (
            "a key of another algorithm",
            graph.clone(),
            Some(foreign),
            decoy.clone(),
        ),
        (
            "a malformed value (not base64)",
            graph.replace(&v, "!!!"),
            Some(pk.clone()),
            decoy.clone(),
        ),
        (
            "a malformed value (too short)",
            graph.replace(&v, "AAAA"),
            Some(pk),
            decoy,
        ),
    ]
}

fn verifications_per_check(alg: &str) -> usize {
    if alg == ALG_ED25519_ML_DSA_65 {
        2
    } else {
        1
    }
}

/// The reproduction: by default the four cases do NOT cost the same. A different signer
/// (the unknown id, verified against the decoy) and a malformed value return before the
/// math; a known signer with a wrong value does it. This is the difference a caller can time.
#[test]
fn by_default_the_cases_do_different_amounts_of_work() {
    let msg = b"a statement";
    for (alg, private, public, decoy, foreign) in algorithms() {
        let mut counts = Vec::new();
        for (name, graph, key, decoy_key) in timing_cases(msg, &private, &public, &decoy, &foreign)
        {
            let key = key.unwrap_or(decoy_key);
            let (_, n) = count(|| crate::verify(msg, &graph, &key));
            counts.push((name, n));
        }
        assert_eq!(
            counts[0].1,
            verifications_per_check(alg),
            "{alg}: {counts:?}"
        );
        assert_eq!(
            counts[1].1, 0,
            "{alg}: the unknown signer does no math: {counts:?}"
        );
        assert_eq!(
            counts[2].1, 0,
            "{alg}: another algorithm's key does none: {counts:?}"
        );
        assert_eq!(
            counts[3].1, 0,
            "{alg}: a malformed value does none: {counts:?}"
        );
    }
}

/// The fix: in the complete mode a known signer with a wrong value, an unknown signer, a key
/// of another algorithm and a malformed value each make the same number of verifications,
/// for every algorithm, on the bytes path, the body path and through the kernel.
#[test]
fn in_the_complete_mode_every_case_does_the_same_work() {
    let msg = b"a statement";
    let k = decoy_kernel();
    for (alg, private, public, decoy, foreign) in algorithms() {
        let want = verifications_per_check(alg);
        for (name, graph, key, decoy_key) in timing_cases(msg, &private, &public, &decoy, &foreign)
        {
            let (_, bytes) = count(|| {
                verify_complete(msg, &graph, key.as_deref(), |a| {
                    assert_eq!(a, alg);
                    Some(decoy_key.clone())
                })
            });
            assert_eq!(bytes, want, "{alg}, {name}: bytes path");

            let fields = parse_sig_graph(&graph).unwrap();
            let decoy_for_plan =
                crate::complete::needs_decoy(alg, key.as_deref()).then_some(&decoy_key);
            let plan =
                crate::complete::plan(&fields, key.as_deref(), decoy_for_plan.map(|d| &d[..]));
            let body = Body::Once(Chunked(Bytes::copy_from_slice(msg), 3).open());
            let (_, body) =
                count(|| block_on(crate::complete::verify_body_complete(body, &fields, plan)));
            assert_eq!(body, want, "{alg}, {name}: body path");

            for path in [Path::Body, Path::Bytes] {
                let req = complete_request(msg, &graph, key.as_deref(), Some(DECOY), path);
                let (_, kernel) = count(|| block_on(k.issue(req, &Capability::root())));
                assert_eq!(kernel, want, "{alg}, {name}: through the kernel ({path:?})");
            }
        }
    }
}

/// Without a decoy template the mode still does the math, against its built-in stand-in.
#[test]
fn without_a_decoy_the_mode_still_does_the_math() {
    let msg = b"a statement";
    for (alg, private, public, decoy, foreign) in algorithms() {
        for (name, graph, key, _) in timing_cases(msg, &private, &public, &decoy, &foreign) {
            let Some(key) = key else { continue };
            let (answer, n) = count(|| verify_complete(msg, &graph, Some(&key), |_| None));
            assert_eq!(n, verifications_per_check(alg), "{alg}, {name}");
            assert_eq!(answer, crate::verify(msg, &graph, &key), "{alg}, {name}");
        }
    }
}

/// The mode answers what the default answers, verdict or error, byte for byte, for every
/// pinned case, with and without a decoy, on both paths. So it never answers valid where
/// the default would not.
#[test]
fn the_mode_answers_exactly_what_the_default_answers() {
    let decoys: Vec<(&str, String)> = algorithms()
        .into_iter()
        .map(|(alg, _, _, decoy, _)| (alg, decoy))
        .collect();
    let decoy_for = |a: &str| {
        decoys
            .iter()
            .find(|(alg, _)| *alg == a)
            .map(|(_, d)| d.as_bytes().to_vec())
    };
    for (name, message, graph, key) in cases() {
        let default = crate::verify(&message, &graph, &key);
        for with_decoy in [false, true] {
            let complete = verify_complete(&message, &graph, Some(&key), |a| {
                with_decoy.then(|| decoy_for(a)).flatten()
            });
            assert_eq!(complete, default, "{name} (decoy: {with_decoy})");
            assert!(
                !complete.as_ref().is_ok_and(Verdict::is_valid)
                    || default.as_ref().is_ok_and(Verdict::is_valid),
                "{name}: the mode answered valid where the default did not"
            );

            let fields = parse_sig_graph(&graph).unwrap();
            let decoy = with_decoy
                .then(|| decoy_for(&fields.algorithm))
                .flatten()
                .filter(|_| crate::complete::needs_decoy(&fields.algorithm, Some(&key)));
            let plan = crate::complete::plan(&fields, Some(&key), decoy.as_deref());
            let body = Body::Once(Chunked(Bytes::copy_from_slice(&message), 4).open());
            let streamed =
                block_on(crate::complete::verify_body_complete(body, &fields, plan)).unwrap();
            assert_eq!(
                streamed.map_err(VerifyError),
                default,
                "{name} (decoy: {with_decoy}), body path"
            );
        }
    }
}

/// Through the kernel: `mode=complete` answers the same bytes, or the same error, as the
/// default, on both paths, for every pinned case.
#[test]
fn through_the_kernel_the_mode_answers_what_the_default_answers() {
    for (name, message, graph, key) in cases() {
        let space_key = OwnedKey(key.clone());
        let kernel = Kernel::new(Arc::new(
            decoy_space()
                .space
                .bind(Exact::new("urn:test:case-key"), space_key),
        ));
        for path in [Path::Body, Path::Bytes] {
            let default = complete_request(&message, &graph, Some(&[]), None, path);
            let default = strip_mode(default);
            let complete = complete_request(&message, &graph, Some(&[]), Some(DECOY), path);
            let a = block_on(kernel.issue(default, &Capability::root()));
            let b = block_on(kernel.issue(complete, &Capability::root()));
            match (a, b) {
                (Ok(a), Ok(b)) => assert_eq!(a.bytes, b.bytes, "{name} ({path:?})"),
                (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "{name} ({path:?})"),
                (a, b) => panic!("{name} ({path:?}): {a:?} vs {b:?}"),
            }
        }
    }
}

/// A key that does not resolve: the default refuses at once; the mode does the math against
/// the decoy first, then refuses with the same error.
#[test]
fn an_unresolvable_key_is_the_same_error_after_the_math() {
    let k = decoy_kernel();
    let msg = b"m";
    let graph = sign_to_graph(msg, &AnySigner::parse(K1_PRIV.as_bytes()).unwrap()).unwrap();
    let unbound = |mode: bool| {
        let mut req = Request::new(Verb::Source, Iri::parse("urn:sign:verify").unwrap())
            .with_arg("in", ArgRef::Inline(msg.to_vec()))
            .with_arg("sig", ArgRef::Inline(graph.as_bytes().to_vec()))
            .with_arg("key", ArgRef::Inline(b"urn:test:nowhere".to_vec()));
        if mode {
            req = req
                .with_arg("mode", ArgRef::Inline(b"complete".to_vec()))
                .with_arg("decoy", ArgRef::Inline(DECOY.as_bytes().to_vec()));
        }
        req
    };
    let (default, n_default) = count(|| block_on(k.issue(unbound(false), &Capability::root())));
    let (complete, n_complete) = count(|| block_on(k.issue(unbound(true), &Capability::root())));
    assert_eq!(
        default.unwrap_err().to_string(),
        complete.unwrap_err().to_string()
    );
    assert_eq!((n_default, n_complete), (0, 1));
}

/// How many key resolutions each case costs in the mode. Not evened out: the decoy is
/// resolved only when the key cannot be used. Pinned so the README's statement stays true.
#[test]
fn the_decoy_is_resolved_only_when_the_key_cannot_be_used() {
    let msg = b"a statement";
    for (alg, private, public, decoy, foreign) in algorithms() {
        let space = decoy_space();
        let resolutions = space.resolutions.clone();
        let kernel = Kernel::new(Arc::new(space.space));
        let mut got = Vec::new();
        for (name, graph, key, _) in timing_cases(msg, &private, &public, &decoy, &foreign) {
            resolutions.store(0, Ordering::SeqCst);
            let req = complete_request(msg, &graph, key.as_deref(), Some(DECOY), Path::Body);
            let _ = block_on(kernel.issue(req, &Capability::root()));
            got.push((name, resolutions.load(Ordering::SeqCst)));
        }
        let counts: Vec<usize> = got.iter().map(|(_, n)| *n).collect();
        assert_eq!(counts, [1, 1, 2, 1, 1], "{alg}: {got:?}");
    }
}

/// The JSON face carries the outcome, the reason, the algorithm, the signer and the text
/// line; the text face is unchanged.
#[test]
fn the_json_face_is_the_typed_verdict() {
    let k = decoy_kernel();
    let msg = b"a statement";
    let graph = sign_to_graph(msg, &AnySigner::parse(K1_PRIV.as_bytes()).unwrap()).unwrap();
    let ask = |key: &str, format: Option<&str>| {
        let mut req = Request::new(Verb::Source, Iri::parse("urn:sign:verify").unwrap())
            .with_arg("in", ArgRef::Inline(msg.to_vec()))
            .with_arg("sig", ArgRef::Inline(graph.as_bytes().to_vec()))
            .with_arg("key", ArgRef::Inline(key.as_bytes().to_vec()));
        if let Some(f) = format {
            req = req.with_arg("format", ArgRef::Inline(f.as_bytes().to_vec()));
        }
        block_on(k.issue(req, &Capability::root())).unwrap()
    };
    let text = ask("urn:test:k1-pub", None);
    assert_eq!(text.repr_type.media_type, "text/plain");
    let text_again = ask("urn:test:k1-pub", Some("text"));
    assert_eq!(text.bytes, text_again.bytes);

    let json = ask("urn:test:k1-pub", Some("json"));
    assert_eq!(json.repr_type.media_type, MEDIA_VERDICT_JSON);
    let v: serde_json::Value = serde_json::from_slice(&json.bytes).unwrap();
    assert_eq!(v["outcome"], "valid");
    assert_eq!(v["reason"], "verified");
    assert_eq!(v["algorithm"], "Ed25519");
    assert_eq!(v["signer"], "a9JuLzyLESJBF9LPZZ4RJk13iu5OhgKvLRQ3q0oQ4pE=");
    let line = String::from_utf8(text.bytes.clone()).unwrap();
    assert_eq!(v["text"], line.trim_end());

    let json = ask("urn:test:k2-pub", Some("json"));
    let v: serde_json::Value = serde_json::from_slice(&json.bytes).unwrap();
    assert_eq!(v["outcome"], "invalid");
    assert_eq!(v["reason"], "signer-mismatch");
    assert_eq!(v["signer"], serde_json::Value::Null);
    assert!(v["text"]
        .as_str()
        .unwrap()
        .starts_with("invalid: provided public key"));
    assert_eq!(
        v.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["algorithm", "outcome", "reason", "signer", "text"]
    );
}

/// Every pinned case: the typed reason agrees with the text, the JSON parses and carries the
/// same text, and an algorithm the module does not verify is still named.
#[test]
fn the_typed_verdict_agrees_with_the_text_for_every_case() {
    for (name, message, graph, key) in cases() {
        let Ok(verdict) = crate::verify(&message, &graph, &key) else {
            continue;
        };
        let text = verdict.render();
        let expected = match text.as_str() {
            t if t.starts_with("valid: ") => Reason::Verified,
            t if t.starts_with("invalid: content hash mismatch") => Reason::ContentHashMismatch,
            t if t.starts_with("invalid: unsupported content-hash") => {
                Reason::UnsupportedContentHash
            }
            t if t.starts_with("invalid: unsupported algorithm") => Reason::UnsupportedAlgorithm,
            t if t.starts_with("invalid: provided public key") => Reason::SignerMismatch,
            t if t.starts_with("invalid: high-S") => Reason::HighS,
            t if t.starts_with("invalid: signature does not verify") => Reason::DoesNotVerify,
            t => panic!("{name}: an answer with no reason: {t}"),
        };
        assert_eq!(verdict.reason(), expected, "{name}");
        assert_eq!(verdict.is_valid(), expected == Reason::Verified, "{name}");
        assert_eq!(format!("{verdict}\n"), text, "{name}");
        let fields = parse_sig_graph(&graph).unwrap();
        assert_eq!(verdict.algorithm(), fields.algorithm, "{name}");
        let v: serde_json::Value = serde_json::from_str(&verdict.to_json()).unwrap();
        assert_eq!(v["text"], text.trim_end(), "{name}");
        assert_eq!(v["reason"], expected.as_str(), "{name}");
    }
}

/// The new arguments' refusals, each naming its argument.
#[test]
fn the_new_arguments_are_refused_by_name() {
    let k = decoy_kernel();
    let msg = b"m";
    let graph = sign_to_graph(msg, &AnySigner::parse(K1_PRIV.as_bytes()).unwrap()).unwrap();
    let base = || {
        Request::new(Verb::Source, Iri::parse("urn:sign:verify").unwrap())
            .with_arg("in", ArgRef::Inline(msg.to_vec()))
            .with_arg("sig", ArgRef::Inline(graph.as_bytes().to_vec()))
    };
    let arg = |r: Request, n: &str, v: &str| r.with_arg(n, ArgRef::Inline(v.as_bytes().to_vec()));
    let refused = |r: Request| block_on(k.issue(r, &Capability::root())).unwrap_err();
    let names = |e: &CoreError| match e {
        CoreError::InvalidArgument { name, .. } => name.clone(),
        CoreError::MissingArgument(name) => format!("missing {name}"),
        other => panic!("not a typed argument refusal: {other:?}"),
    };

    let e = refused(arg(arg(base(), "key", "urn:test:k1-pub"), "format", "xml"));
    assert_eq!(names(&e), "format");
    let e = refused(arg(arg(base(), "key", "urn:test:k1-pub"), "mode", "fast"));
    assert_eq!(names(&e), "mode");
    let e = refused(arg(arg(base(), "key", "urn:test:k1-pub"), "decoy", DECOY));
    assert_eq!(names(&e), "decoy");
    assert!(e.to_string().contains("mode=complete"), "{e}");
    let e = refused(arg(base(), "mode", "complete"));
    assert_eq!(names(&e), "missing key");
    let e = refused(arg(
        arg(base(), "mode", "complete"),
        "decoy",
        "https://example.com/decoy/",
    ));
    assert_eq!(names(&e), "decoy");
    assert!(e.to_string().contains("https"), "{e}");
}

/// The decoy IRI's segment for every algorithm parses as an IRI.
#[test]
fn every_decoy_iri_parses() {
    for (alg, ..) in algorithms() {
        let iri = decoy_iri(DECOY, alg).unwrap();
        assert!(Iri::parse(&iri).is_ok(), "{iri}");
    }
    assert_eq!(decoy_iri(DECOY, "Ed448"), None);
}

// ---- helpers ------------------------------------------------------------------------------

/// The decoy template the test kernel serves.
const DECOY: &str = "urn:test:decoy:algorithm:";

#[derive(Clone, Copy, Debug)]
enum Path {
    Body,
    Bytes,
}

/// A space with every algorithm's decoy and the keys of `algorithms()`, counting the key
/// resolutions it serves.
struct CountingSpace {
    space: ikigai_core::EndpointSpace,
    resolutions: Arc<AtomicUsize>,
}

struct Counted(Vec<u8>, Arc<AtomicUsize>);

#[async_trait]
impl Endpoint for Counted {
    async fn invoke(&self, _inv: &Invocation<'_>) -> CoreResult<Representation> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(Representation::new(
            ReprType::new("application/octet-stream"),
            self.0.clone(),
        ))
    }
}

fn decoy_space() -> CountingSpace {
    let resolutions = Arc::new(AtomicUsize::new(0));
    let mut space = test_space();
    for (alg, _, public, decoy, foreign) in algorithms() {
        let seg = decoy_iri("", alg).unwrap();
        for (iri, bytes) in [
            (format!("{DECOY}{seg}"), decoy),
            (format!("urn:test:pk:{seg}"), public),
            (format!("urn:test:foreign:{seg}"), foreign),
        ] {
            space = space.bind(
                Exact::new(&iri),
                Counted(bytes.into_bytes(), resolutions.clone()),
            );
        }
    }
    CountingSpace { space, resolutions }
}

fn decoy_kernel() -> Kernel {
    Kernel::new(Arc::new(decoy_space().space))
}

/// A verify request in the complete mode. `key` is the key's BYTES, mapped back to the IRI
/// the decoy space serves them under (`Some(&[])` is `urn:test:case-key`).
fn complete_request(
    msg: &[u8],
    graph: &str,
    key: Option<&[u8]>,
    decoy: Option<&str>,
    path: Path,
) -> Request {
    let mut req = Request::new(Verb::Source, Iri::parse("urn:sign:verify").unwrap())
        .with_arg("in", ArgRef::Inline(msg.to_vec()))
        .with_arg("sig", ArgRef::Inline(graph.as_bytes().to_vec()))
        .with_arg("mode", ArgRef::Inline(b"complete".to_vec()));
    if let Some(key) = key {
        let iri = key_iri(key);
        req = req.with_arg("key", ArgRef::Inline(iri.into_bytes()));
    }
    if let Some(decoy) = decoy {
        req = req.with_arg("decoy", ArgRef::Inline(decoy.as_bytes().to_vec()));
    }
    match path {
        Path::Body => req,
        Path::Bytes => bytes_path(&req),
    }
}

/// The same request in the default mode.
fn strip_mode(mut req: Request) -> Request {
    req.args.remove("mode");
    req.args.remove("decoy");
    req
}

/// The IRI [`decoy_space`] serves `key` under.
fn key_iri(key: &[u8]) -> String {
    if key.is_empty() {
        return "urn:test:case-key".to_string();
    }
    for (alg, _, public, _, foreign) in algorithms() {
        let seg = decoy_iri("", alg).unwrap();
        if key == public.as_bytes() {
            return format!("urn:test:pk:{seg}");
        }
        if key == foreign.as_bytes() {
            return format!("urn:test:foreign:{seg}");
        }
    }
    panic!("a key the decoy space does not serve");
}
