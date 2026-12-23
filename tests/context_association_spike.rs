//! Design spike for ledger #5028 (docs/design/context-associations.md). Nothing here is shipped
//! API: it shows that ONE TriG dataset can carry signed graphs and, beside each, a context graph
//! holding `<ctx> ca:aboutGraph <target>` with the `sig:` triples, the signature taken over the
//! target graph's RDFC-1.0 canonical form (from `ikigai-rdf`, the family's one implementation),
//! and that the existing `urn:sign:sign` and `urn:sign:verify` endpoints do the cryptography
//! unchanged. `verify_dataset` is the note's verifier steps 1 to 7, in order. It also runs the
//! decode query on Oxigraph. The context-association vocabulary is the w3id namespace the spec
//! names; it is used here as a plain IRI (we implement the spec, we do not copy its text).

use async_trait::async_trait;
use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, Endpoint, Exact, Invocation, Iri, Kernel, ReprType, Representation,
    Request, Result as CoreResult, Verb,
};
use oxigraph::sparql::{QueryResults, SparqlEvaluator};
use oxigraph::store::Store;
use oxrdf::{
    Dataset, GraphNameRef, LiteralRef, NamedNode, NamedNodeRef, NamedOrBlankNode,
    NamedOrBlankNodeRef, QuadRef, Term, TermRef,
};
use oxrdfio::{RdfFormat, RdfParser, RdfSerializer};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::Arc;

const ABOUT: &str = "https://w3id.org/context-associations#aboutGraph";
const ORIGINAL_NAME: &str = "https://w3id.org/context-associations#originalName";
/// The spec's structural predicates (spec.bs at dc629a83, lines 107-114): never content.
const STRUCTURAL: [&str; 2] = [ABOUT, ORIGINAL_NAME];
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
/// The one `sig:canonicalization` value the profile knows (build item B3).
const RDFC_1_0: &str = "RDFC-1.0";
/// The context graph's name: this prefix, then the hex SHA-256 of `context_name`'s preimage.
const CONTEXT_PREFIX: &str = "urn:sign:context:sha256:";

const K1_PRIV: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIEIW/m80W4IrD82k3Mos0l4aeyfOkZMMZXqEYt6jpawc\n\
-----END PRIVATE KEY-----\n";
const K1_PUB: &str = "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAa9JuLzyLESJBF9LPZZ4RJk13iu5OhgKvLRQ3q0oQ4pE=\n\
-----END PUBLIC KEY-----\n";

/// The record to sign: one named graph, skolemized (no blank nodes, the profile's rule), with a
/// literal that needs escaping.
const RECORD: &str = r#"
@prefix ex: <urn:example:> .
<urn:example:record> {
  ex:run-1 ex:worker "worker-1" ; ex:note "two\nlines" .
  ex:item-5028 ex:result ex:run-1 .
}
"#;

/// The same content as `RECORD` under a second graph name.
const COPY: &str = r#"
@prefix ex: <urn:example:> .
<urn:example:copy> {
  ex:run-1 ex:worker "worker-1" ; ex:note "two\nlines" .
  ex:item-5028 ex:result ex:run-1 .
}
"#;

/// A second record with different content.
const OTHER: &str = r#"
@prefix ex: <urn:example:> .
<urn:example:other> { ex:run-2 ex:worker "worker-2" . }
"#;

fn sig(local: &str) -> String {
    format!("{}{local}", ikigai_sign::SIG_NS)
}

struct Key(Vec<u8>);

#[async_trait]
impl Endpoint for Key {
    async fn invoke(&self, _inv: &Invocation<'_>) -> CoreResult<Representation> {
        Ok(Representation::new(
            ReprType::new("application/octet-stream"),
            self.0.clone(),
        ))
    }
}

fn kernel() -> Kernel {
    let space = ikigai_sign::space()
        .bind(Exact::new("urn:test:priv"), Key(K1_PRIV.into()))
        .bind(Exact::new("urn:test:pub"), Key(K1_PUB.into()));
    Kernel::new(Arc::new(space))
}

fn call(
    k: &Kernel,
    endpoint: &str,
    args: &[(&str, &[u8])],
    cap: &Capability,
) -> Result<String, String> {
    let mut req = Request::new(Verb::Source, Iri::parse(endpoint).unwrap());
    for (name, v) in args {
        req = req.with_arg(*name, ArgRef::Inline(v.to_vec()));
    }
    block_on(k.issue(req, cap))
        .map(|r| String::from_utf8(r.bytes).unwrap())
        .map_err(|e| format!("refused: {e}"))
}

fn parse_trig(trig: &str) -> Dataset {
    RdfParser::from_format(RdfFormat::TriG)
        .for_slice(trig.as_bytes())
        .map(|q| q.expect("valid TriG"))
        .collect()
}

fn to_trig(ds: &Dataset) -> String {
    let mut w = RdfSerializer::from_format(RdfFormat::TriG).for_writer(Vec::new());
    for q in ds {
        w.serialize_quad(q).unwrap();
    }
    String::from_utf8(w.finish().unwrap()).unwrap()
}

fn nn(iri: &str) -> NamedNodeRef<'_> {
    NamedNodeRef::new(iri).unwrap()
}

/// The context graph's name, exactly: `urn:sign:context:sha256:` followed by the lowercase hex
/// SHA-256 of the UTF-8 bytes of the signature node's IRI, one LF (0x0A), and the UTF-8 bytes of
/// the target graph's IRI, both without angle brackets. An IRI cannot hold a LF (RFC 3987), so
/// the preimage splits one way only. The same signature about two graph names gives two names.
fn context_name(signature_node: &str, target: &str) -> NamedNode {
    let mut h = Sha256::new();
    h.update(signature_node.as_bytes());
    h.update(b"\n");
    h.update(target.as_bytes());
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    NamedNode::new(format!("{CONTEXT_PREFIX}{hex}")).unwrap()
}

/// The target graph's RDFC-1.0 canonical N-Quads from `ikigai_rdf::canonicalize_dataset`, taken
/// over its CONTENT triples only (the spec's structural predicates are left out) and as a default
/// graph, so the graph's name is a locator and not part of what is signed. A target with a blank
/// node is refused, as ikigai-credential refuses one: everything the profile signs is skolemized.
fn canonical_bytes(ds: &Dataset, target: NamedNodeRef<'_>) -> Result<Vec<u8>, String> {
    let mut g = Dataset::new();
    for q in ds.quads_for_graph_name(target) {
        if STRUCTURAL.contains(&q.predicate.as_str()) {
            continue;
        }
        if matches!(q.subject, NamedOrBlankNodeRef::BlankNode(_))
            || matches!(q.object, TermRef::BlankNode(_))
        {
            return Err(format!(
                "refused: the graph <{}> has a blank node; the profile signs skolemized graphs only",
                target.as_str()
            ));
        }
        g.insert(QuadRef::new(
            q.subject,
            q.predicate,
            q.object,
            GraphNameRef::DefaultGraph,
        ));
    }
    let (nquads, _) = ikigai_rdf::canonicalize_dataset(&g).map_err(|e| format!("refused: {e}"))?;
    Ok(nquads.into_bytes())
}

/// Sign `target` in `ds` and add its context graph: the signature node's triples, the
/// `sig:canonicalization "RDFC-1.0"` literal, and the anchor `<ctx> ca:aboutGraph <target>`.
/// Returns the context graph's name.
fn sign_into(k: &Kernel, ds: &mut Dataset, target: &str) -> NamedNode {
    let t = NamedNode::new(target).unwrap();
    let canon = canonical_bytes(ds, t.as_ref()).expect("a skolemized target");
    let sig_ttl = call(
        k,
        "urn:sign:sign",
        &[("in", &canon), ("key", b"urn:test:priv")],
        &Capability::scoped([ikigai_sign::CAP_SIGN]),
    )
    .expect("signed");
    let sig_ds: Dataset = RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(sig_ttl.as_bytes())
        .map(|q| q.unwrap())
        .collect();
    let NamedOrBlankNode::NamedNode(node) = sig_ds.iter().next().unwrap().subject.into_owned()
    else {
        panic!("the signature node is a skolem IRI, never a blank node")
    };
    let ctx = context_name(node.as_str(), target);
    for q in &sig_ds {
        ds.insert(QuadRef::new(q.subject, q.predicate, q.object, &ctx));
    }
    let canonicalization = sig("canonicalization");
    ds.insert(QuadRef::new(
        &node,
        nn(&canonicalization),
        LiteralRef::new_simple_literal(RDFC_1_0),
        &ctx,
    ));
    ds.insert(QuadRef::new(&ctx, nn(ABOUT), &t, &ctx));
    ctx
}

fn sign_graph(k: &Kernel, trig: &str, target: &str) -> Dataset {
    let mut ds = parse_trig(trig);
    sign_into(k, &mut ds, target);
    ds
}

/// Whether a context graph is a SIGNATURE context: its triples type at least one node
/// `sig:Signature`. One with two such nodes is still a signature context, and step 6's existing
/// verifier refuses it, so a malformed signature is reported, never skipped.
fn is_signature_context(ds: &Dataset, ctx: NamedNodeRef<'_>) -> bool {
    let signature = sig("Signature");
    ds.quads_for_graph_name(ctx).any(|q| {
        q.predicate.as_str() == RDF_TYPE
            && matches!(q.object, TermRef::NamedNode(n) if n.as_str() == signature)
    })
}

/// The note's verifier steps 1 to 7, in order. `graph` is `urn:sign:verify-graph`'s `graph=`
/// argument. `Err` is a refusal, a sentence that names the graph.
fn verify_dataset(
    k: &Kernel,
    trig: &str,
    key_iri: &str,
    graph: Option<&str>,
) -> Result<String, String> {
    // 1. Parse.
    let ds: Dataset = RdfParser::from_format(RdfFormat::TriG)
        .for_slice(trig.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("refused: the dataset is not TriG: {e}"))?;
    // 2. Find the context graphs: a named graph C holding `C ca:aboutGraph T`. Refuse an anchor
    //    in the default graph, an anchor whose subject is not its graph's name, a context with
    //    more than one anchor, and any ca:originalName (the profile never relabels; decision 4).
    if let Some(q) = ds.iter().find(|q| q.predicate.as_str() == ORIGINAL_NAME) {
        return Err(format!(
            "refused: the dataset carries ca:originalName (on {}); this profile never relabels a graph, so it does not verify a relabeled dataset",
            q.subject
        ));
    }
    let mut contexts: Vec<(NamedNodeRef<'_>, TermRef<'_>)> = Vec::new();
    for q in ds.iter().filter(|q| q.predicate.as_str() == ABOUT) {
        let GraphNameRef::NamedNode(c) = q.graph_name else {
            return Err(
                "refused: an anchor triple sits in the default graph, not in a context graph"
                    .into(),
            );
        };
        if NamedOrBlankNode::from(c) != q.subject.into_owned() {
            return Err(format!("refused: the context graph <{}> holds an anchor whose subject is not the graph's own name", c.as_str()));
        }
        contexts.push((c, q.object));
    }
    for (c, _) in &contexts {
        let anchors = contexts.iter().filter(|(d, _)| d == c).count();
        if anchors != 1 {
            return Err(format!(
                "refused: the context graph <{}> has {anchors} anchor triples, not one",
                c.as_str()
            ));
        }
    }
    // 3. Pick the target and its ONE signature context. Signature contexts are counted per
    //    target; every other context (a source's metadata, say) is ignored and not attested.
    let signed: Vec<_> = contexts
        .iter()
        .filter(|(c, _)| is_signature_context(&ds, *c))
        .collect();
    let target: Term = match graph {
        Some(g) => NamedNode::new(g)
            .map_err(|e| format!("refused: graph= is not an IRI: {e}"))?
            .into(),
        None => {
            let targets: BTreeSet<String> = signed.iter().map(|(_, t)| t.to_string()).collect();
            match targets.len() {
                0 => return Err("refused: no signature context graph in this dataset".into()),
                1 => signed[0].1.into_owned(),
                n => {
                    return Err(format!(
                        "refused: this dataset signs {n} graphs ({}); name the one to verify with graph=",
                        targets.into_iter().collect::<Vec<_>>().join(", ")
                    ))
                }
            }
        }
    };
    let about: Vec<NamedNodeRef<'_>> = signed
        .iter()
        .filter(|(_, t)| t.into_owned() == target)
        .map(|(c, _)| *c)
        .collect();
    let ctx = match about.as_slice() {
        [one] => *one,
        many => {
            return Err(format!(
                "refused: {} signature context graphs are about {target}; verification reads exactly one",
                many.len()
            ))
        }
    };
    // 4. The target: an IRI, a graph in this dataset, with at least one content triple, and not
    //    itself a context graph (chains are out of profile).
    let Term::NamedNode(target) = target else {
        return Err(format!(
            "refused: the context graph <{}> is about {target}, which is not an IRI",
            ctx.as_str()
        ));
    };
    if ds.quads_for_graph_name(&target).next().is_none() {
        return Err(format!(
            "refused: the context graph <{}> is about <{}>, which is not a graph in this dataset",
            ctx.as_str(),
            target.as_str()
        ));
    }
    if !ds
        .quads_for_graph_name(&target)
        .any(|q| !STRUCTURAL.contains(&q.predicate.as_str()))
    {
        return Err(format!(
            "refused: the graph <{}> has no content triples, so there is nothing to sign",
            target.as_str()
        ));
    }
    if contexts.iter().any(|(c, _)| *c == target.as_ref()) {
        return Err(format!(
            "refused: the graph <{}> is itself a context graph; this profile does not verify a signature over a context",
            target.as_str()
        ));
    }
    // 5. Canonicalize the target's content triples (refusing a blank node).
    let canon = canonical_bytes(&ds, target.as_ref())?;
    // 6. sig:canonicalization must say RDFC-1.0, once. Then hand the context's own triples (the
    //    anchor removed) to the existing verifier, with the canonical bytes as the message. It
    //    refuses two signature nodes, a repeated field, high-S, a wrong key algorithm.
    let canonicalization = sig("canonicalization");
    let values: BTreeSet<String> = ds
        .quads_for_graph_name(ctx)
        .filter(|q| q.predicate.as_str() == canonicalization)
        .map(|q| q.object.to_string())
        .collect();
    let expected = format!("\"{RDFC_1_0}\"");
    match values.iter().collect::<Vec<_>>().as_slice() {
        [v] if **v == expected => {}
        [] => {
            return Err(format!(
                "refused: the signature in <{}> does not say how <{}> was canonicalized (no sig:canonicalization)",
                ctx.as_str(),
                target.as_str()
            ))
        }
        [v] => {
            return Err(format!(
                "refused: the signature in <{}> names canonicalization {v}, which this verifier does not know; it knows \"{RDFC_1_0}\"",
                ctx.as_str()
            ))
        }
        many => {
            return Err(format!(
                "refused: the signature in <{}> names {} canonicalizations",
                ctx.as_str(),
                many.len()
            ))
        }
    }
    let sig_nt: String = ds
        .quads_for_graph_name(ctx)
        .filter(|q| q.predicate.as_str() != ABOUT)
        .map(|q| format!("{} {} {} .\n", q.subject, q.predicate, q.object))
        .collect();
    let verdict = call(
        k,
        "urn:sign:verify",
        &[
            ("in", &canon),
            ("sig", sig_nt.as_bytes()),
            ("key", key_iri.as_bytes()),
        ],
        &Capability::root(),
    )?;
    // 7. The verdict, `valid:` or `invalid:` first, naming the graph it checked.
    Ok(format!(
        "{} (graph <{}>)",
        verdict.trim_end(),
        target.as_str()
    ))
}

fn the_context(ds: &Dataset) -> NamedNode {
    match ds
        .iter()
        .find(|q| q.predicate.as_str() == ABOUT)
        .unwrap()
        .graph_name
    {
        GraphNameRef::NamedNode(c) => c.into_owned(),
        _ => unreachable!(),
    }
}

#[test]
fn one_dataset_carries_the_graph_and_its_signature() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    let trig = to_trig(&ds);
    assert!(
        trig.contains("aboutGraph") && trig.contains("sign#algorithm"),
        "the context is there:\n{trig}"
    );
    // No blank-node graph name: every graph is named by an IRI (the skolem profile).
    assert!(ds
        .iter()
        .all(|q| matches!(q.graph_name, GraphNameRef::NamedNode(_))));
    // The context graph's name is its own, and the signature node keeps today's name.
    assert!(the_context(&ds).as_str().starts_with(CONTEXT_PREFIX));
    assert!(trig.contains("<urn:sign:sha256:"), "{trig}");
    let verdict = verify_dataset(&k, &trig, "urn:test:pub", None).unwrap();
    assert!(
        verdict.starts_with("valid:") && verdict.ends_with("(graph <urn:example:record>)"),
        "{verdict}"
    );
}

#[test]
fn the_context_name_is_the_defined_preimage() {
    // Pinned outside Rust: printf 'urn:sign:sha256:aa\nurn:example:record' | sha256sum
    // (GNU coreutils 9.4).
    assert_eq!(
        context_name("urn:sign:sha256:aa", "urn:example:record").as_str(),
        "urn:sign:context:sha256:24338046b7118df10bb95a74ff497f536e1dc530f21a105dcdcd9a5bcba5802a"
    );
    assert_ne!(
        context_name("urn:sign:sha256:aa", "urn:example:record"),
        context_name("urn:sign:sha256:aa", "urn:example:copy")
    );
}

#[test]
fn the_signature_survives_a_reserialization() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    // Write it again with prefixes: different bytes, same graph, same canonical form. Byte
    // signing could not do this.
    let mut w = RdfSerializer::from_format(RdfFormat::TriG)
        .with_prefix("ex", "urn:example:")
        .unwrap()
        .with_prefix("sig", ikigai_sign::SIG_NS)
        .unwrap()
        .for_writer(Vec::new());
    for q in &ds {
        w.serialize_quad(q).unwrap();
    }
    let rewritten = String::from_utf8(w.finish().unwrap()).unwrap();
    assert_ne!(rewritten, to_trig(&ds));
    let verdict = verify_dataset(&k, &rewritten, "urn:test:pub", None).unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
}

#[test]
fn one_record_under_two_graph_names_gives_two_contexts_that_each_verify() {
    let k = kernel();
    let mut ds = parse_trig(&format!("{RECORD}{COPY}"));
    let a = sign_into(&k, &mut ds, "urn:example:record");
    let b = sign_into(&k, &mut ds, "urn:example:copy");
    // One key, one content: one signature node, deterministic. Two targets: two context graphs,
    // each with one anchor, so the merge that broke the first design does not happen.
    assert_ne!(a, b);
    let nodes: BTreeSet<_> = ds
        .iter()
        .filter(|q| q.predicate.as_str() == RDF_TYPE)
        .map(|q| q.subject.to_string())
        .collect();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    let trig = to_trig(&parse_trig(&to_trig(&ds)));
    for g in ["urn:example:record", "urn:example:copy"] {
        let verdict = verify_dataset(&k, &trig, "urn:test:pub", Some(g)).unwrap();
        assert!(
            verdict.starts_with("valid:") && verdict.ends_with(&format!("(graph <{g}>)")),
            "{verdict}"
        );
    }
    // Without graph= the verifier does not guess between them.
    let err = verify_dataset(&k, &trig, "urn:test:pub", None).unwrap_err();
    assert!(
        err.contains("signs 2 graphs") && err.contains("graph="),
        "{err}"
    );
}

#[test]
fn two_signed_graphs_of_different_content_each_verify_by_graph() {
    let k = kernel();
    let mut ds = parse_trig(&format!("{RECORD}{OTHER}"));
    sign_into(&k, &mut ds, "urn:example:record");
    sign_into(&k, &mut ds, "urn:example:other");
    let trig = to_trig(&ds);
    for g in ["urn:example:record", "urn:example:other"] {
        let verdict = verify_dataset(&k, &trig, "urn:test:pub", Some(g)).unwrap();
        assert!(verdict.starts_with("valid:"), "{g}: {verdict}");
    }
    // A change to one graph makes only that graph's verdict invalid.
    let changed = trig.replace("worker-2", "worker-3");
    let other = verify_dataset(&k, &changed, "urn:test:pub", Some("urn:example:other")).unwrap();
    assert!(other.starts_with("invalid:"), "{other}");
    let record = verify_dataset(&k, &changed, "urn:test:pub", Some("urn:example:record")).unwrap();
    assert!(record.starts_with("valid:"), "{record}");
    // graph= naming a graph nobody signed.
    let err = verify_dataset(&k, &trig, "urn:test:pub", Some("urn:example:none")).unwrap_err();
    assert!(
        err.contains("0 signature context graphs are about <urn:example:none>"),
        "{err}"
    );
}

#[test]
fn a_metadata_context_beside_the_signature_is_left_alone() {
    let k = kernel();
    let mut ds = sign_graph(&k, RECORD, "urn:example:record");
    // ikigai-knowledge's shape: a second context about the same graph, holding source metadata.
    let meta = nn("urn:knowledge:source:name:example");
    ds.insert(QuadRef::new(
        meta,
        nn(ABOUT),
        nn("urn:example:record"),
        meta,
    ));
    ds.insert(QuadRef::new(
        meta,
        nn("http://purl.org/dc/terms/source"),
        nn("https://example.org/upstream"),
        meta,
    ));
    let verdict = verify_dataset(&k, &to_trig(&ds), "urn:test:pub", None).unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
    // Changing the metadata does not change the verdict: none of it is attested.
    let mut changed = ds.clone();
    changed.insert(QuadRef::new(
        meta,
        nn("http://purl.org/dc/terms/title"),
        LiteralRef::new_simple_literal("unsigned"),
        meta,
    ));
    let verdict = verify_dataset(&k, &to_trig(&changed), "urn:test:pub", None).unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
}

#[test]
fn a_target_with_a_blank_node_is_refused() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    let trig = to_trig(&ds).replace("<urn:example:run-1>", "_:run");
    let err = verify_dataset(&k, &trig, "urn:test:pub", None).unwrap_err();
    assert!(
        err.starts_with("refused:")
            && err.contains("urn:example:record")
            && err.contains("blank node"),
        "{err}"
    );
}

#[test]
fn a_dataset_carrying_original_name_is_refused() {
    let k = kernel();
    let mut ds = sign_graph(&k, RECORD, "urn:example:record");
    let t = nn("urn:example:record");
    ds.insert(QuadRef::new(
        t,
        nn(ORIGINAL_NAME),
        nn("urn:example:old-name"),
        t,
    ));
    // It is not content (the canonical bytes do not change), but the verifier refuses it.
    assert_eq!(
        canonical_bytes(&ds, t).unwrap(),
        canonical_bytes(&parse_trig(RECORD), t).unwrap()
    );
    let err = verify_dataset(&k, &to_trig(&ds), "urn:test:pub", None).unwrap_err();
    assert!(
        err.starts_with("refused:") && err.contains("ca:originalName"),
        "{err}"
    );
}

#[test]
fn a_target_that_is_itself_a_context_graph_is_refused() {
    let k = kernel();
    let mut ds = parse_trig(&format!("{RECORD}{OTHER}"));
    // The record also says it is about another graph: a context with content, then signed.
    let t = nn("urn:example:record");
    ds.insert(QuadRef::new(t, nn(ABOUT), nn("urn:example:other"), t));
    sign_into(&k, &mut ds, "urn:example:record");
    let err = verify_dataset(
        &k,
        &to_trig(&ds),
        "urn:test:pub",
        Some("urn:example:record"),
    )
    .unwrap_err();
    assert!(
        err.starts_with("refused:") && err.contains("is itself a context graph"),
        "{err}"
    );
}

#[test]
fn a_target_with_no_content_triples_is_refused() {
    let k = kernel();
    // A graph whose only triple is structural canonicalizes to nothing.
    let mut ds = parse_trig(RECORD);
    let t = nn("urn:example:empty");
    ds.insert(QuadRef::new(t, nn(ABOUT), nn("urn:example:record"), t));
    sign_into(&k, &mut ds, "urn:example:empty");
    let err =
        verify_dataset(&k, &to_trig(&ds), "urn:test:pub", Some("urn:example:empty")).unwrap_err();
    assert!(
        err.starts_with("refused:") && err.contains("has no content triples"),
        "{err}"
    );
}

#[test]
fn an_absent_or_unknown_canonicalization_is_refused() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    let trig = to_trig(&ds);
    // The existing verifier ignores the term (src/lib.rs 893-895); the graph verifier does not.
    let canonicalization = sig("canonicalization");
    let absent: Dataset = ds
        .iter()
        .filter(|q| q.predicate.as_str() != canonicalization)
        .map(|q| q.into_owned())
        .collect();
    assert_eq!(absent.len() + 1, ds.len());
    let err = verify_dataset(&k, &to_trig(&absent), "urn:test:pub", None).unwrap_err();
    assert!(err.contains("no sig:canonicalization"), "{err}");
    let unknown = trig.replace("\"RDFC-1.0\"", "\"URDNA2015\"");
    let err = verify_dataset(&k, &unknown, "urn:test:pub", None).unwrap_err();
    assert!(
        err.contains("canonicalization \"URDNA2015\"") && err.contains("does not know"),
        "{err}"
    );
}

#[test]
fn a_context_with_two_signature_nodes_is_refused_by_the_existing_verifier() {
    let k = kernel();
    let mut ds = sign_graph(&k, RECORD, "urn:example:record");
    let ctx = the_context(&ds);
    // A second signature node (another graph's) copied into the same context.
    let mut other = parse_trig(OTHER);
    let other_ctx = sign_into(&k, &mut other, "urn:example:other");
    for q in other.quads_for_graph_name(&other_ctx) {
        if q.predicate.as_str() != ABOUT {
            ds.insert(QuadRef::new(q.subject, q.predicate, q.object, &ctx));
        }
    }
    let err = verify_dataset(&k, &to_trig(&ds), "urn:test:pub", None).unwrap_err();
    assert!(
        err.starts_with("refused:") && err.contains("2 `sig:Signature` nodes"),
        "{err}"
    );
}

#[test]
fn a_changed_triple_in_the_target_is_invalid() {
    let k = kernel();
    let trig = to_trig(&sign_graph(&k, RECORD, "urn:example:record"));
    let verdict = verify_dataset(
        &k,
        &trig.replace("worker-1", "worker-2"),
        "urn:test:pub",
        None,
    )
    .unwrap();
    assert!(
        verdict.starts_with("invalid:") && verdict.contains("content hash mismatch"),
        "{verdict}"
    );
}

#[test]
fn a_context_naming_a_graph_that_is_not_there_is_refused() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    // Drop the signed graph: the context still says it is about it.
    let gone = nn("urn:example:record");
    let kept: Dataset = ds
        .iter()
        .filter(|q| q.graph_name != GraphNameRef::NamedNode(gone))
        .map(|q| q.into_owned())
        .collect();
    let err = verify_dataset(&k, &to_trig(&kept), "urn:test:pub", None).unwrap_err();
    assert!(
        err.starts_with("refused:")
            && err.contains("urn:example:record")
            && err.contains("not a graph in this dataset"),
        "{err}"
    );
}

#[test]
fn a_dataset_with_no_context_or_two_anchors_is_refused() {
    let k = kernel();
    let err = verify_dataset(&k, RECORD, "urn:test:pub", None).unwrap_err();
    assert!(err.contains("no signature context graph"), "{err}");
    // A context with two anchors is refused before anything else.
    let mut two = sign_graph(&k, RECORD, "urn:example:record");
    let c = the_context(&two);
    two.insert(QuadRef::new(&c, nn(ABOUT), nn("urn:example:other"), &c));
    let err = verify_dataset(&k, &to_trig(&two), "urn:test:pub", None).unwrap_err();
    assert!(err.contains("has 2 anchor triples, not one"), "{err}");
}

#[test]
fn the_one_hop_decode_query_runs_on_oxigraph() {
    let k = kernel();
    let trig = to_trig(&sign_graph(&k, RECORD, "urn:example:record"));
    let store = Store::new().unwrap();
    for q in parse_trig(&trig).iter() {
        store.insert(q).unwrap();
    }
    let rows = |query: &str, union: bool| -> usize {
        let mut prepared = SparqlEvaluator::new().parse_query(query).unwrap();
        if union {
            prepared.dataset_mut().set_default_graph_as_union();
        }
        match prepared.on_store(&store).execute().unwrap() {
            QueryResults::Solutions(s) => s.count(),
            _ => panic!("a SELECT"),
        }
    };
    // `?ctx ca:aboutGraph …` outside a GRAPH block needs the union default graph on Oxigraph.
    let decode = "PREFIX ca: <https://w3id.org/context-associations#> \
        SELECT ?ctx ?s ?p ?o WHERE { ?ctx ca:aboutGraph <urn:example:record> . GRAPH ?ctx { ?s ?p ?o } \
        FILTER (!sameTerm(?p, ca:aboutGraph)) }";
    assert_eq!(
        rows(decode, true),
        6,
        "four sig: fields, the rdf:type and sig:canonicalization"
    );
    assert_eq!(
        rows(decode, false),
        0,
        "without the union, Oxigraph's default graph is empty"
    );
    // The spec's Jena name for the union graph is just another graph name to Oxigraph.
    let jena = "PREFIX ca: <https://w3id.org/context-associations#> \
        SELECT * WHERE { GRAPH <urn:x-arq:UnionGraph> { ?c ca:aboutGraph ?t } }";
    assert_eq!(rows(jena, true), 0, "Oxigraph has no urn:x-arq:UnionGraph");
    // One hop with every pattern inside GRAPH works on Oxigraph with and without the union
    // default graph. The spec's `ca:aboutGraph*` closure crosses graphs and needs the union.
    let one_hop = "PREFIX ca: <https://w3id.org/context-associations#> \
        SELECT ?ctx ?s ?p ?o WHERE { GRAPH ?ctx { ?ctx ca:aboutGraph <urn:example:record> . ?s ?p ?o } \
        FILTER (!sameTerm(?p, ca:aboutGraph)) }";
    assert_eq!(rows(one_hop, false), 6);
    assert_eq!(rows(one_hop, true), 6);
    // And the target's own triples: the other half of "this graph and everything said about it".
    assert_eq!(
        rows(
            "SELECT * WHERE { GRAPH <urn:example:record> { ?s ?p ?o } }",
            false
        ),
        3
    );
}
