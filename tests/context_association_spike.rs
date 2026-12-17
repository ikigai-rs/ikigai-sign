//! Design spike for ledger #5028 (docs/design/context-associations.md). Nothing here is shipped
//! API: it shows that ONE TriG dataset can carry a signed graph and, beside it, a context graph
//! holding `<ctx> ca:aboutGraph <target>` with the `sig:` triples, the signature taken over the
//! target graph's RDFC-1.0 canonical form (from `ikigai-rdf`, the family's one implementation),
//! and that the existing `urn:sign:sign` and
//! `urn:sign:verify` endpoints do the cryptography unchanged. It also runs the decode query on
//! Oxigraph. The context-association vocabulary is the w3id namespace the spec names; it is used
//! here as a plain IRI (we implement the spec, we do not copy its text).

use async_trait::async_trait;
use futures::executor::block_on;
use ikigai_core::{
    ArgRef, Capability, Endpoint, Exact, Invocation, Iri, Kernel, ReprType, Representation,
    Request, Result as CoreResult, Verb,
};
use oxigraph::sparql::{QueryResults, SparqlEvaluator};
use oxigraph::store::Store;
use oxrdf::{
    Dataset, GraphNameRef, NamedNode, NamedNodeRef, NamedOrBlankNode, QuadRef, Term, TermRef,
};
use oxrdfio::{RdfFormat, RdfParser, RdfSerializer};
use std::sync::Arc;

const ABOUT: &str = "https://w3id.org/context-associations#aboutGraph";
/// The spec's structural predicates (spec.bs at dc629a83, lines 107-114): never content.
const STRUCTURAL: [&str; 2] = [ABOUT, "https://w3id.org/context-associations#originalName"];
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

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

fn call(k: &Kernel, endpoint: &str, args: &[(&str, &[u8])], cap: &Capability) -> String {
    let mut req = Request::new(Verb::Source, Iri::parse(endpoint).unwrap());
    for (name, v) in args {
        req = req.with_arg(*name, ArgRef::Inline(v.to_vec()));
    }
    String::from_utf8(block_on(k.issue(req, cap)).expect("call ok").bytes).unwrap()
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
        if matches!(q.subject, oxrdf::NamedOrBlankNodeRef::BlankNode(_))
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

/// Sign `target` and return the dataset with the context graph added. The context graph is named
/// by the signature node, a skolem IRI (`urn:sign:sha256:<hash of the signature value>`).
fn sign_graph(k: &Kernel, trig: &str, target: &str) -> Dataset {
    let mut ds = parse_trig(trig);
    let t = NamedNode::new(target).unwrap();
    let canon = canonical_bytes(&ds, t.as_ref()).expect("a skolemized target");
    let sig = call(
        k,
        "urn:sign:sign",
        &[("in", &canon), ("key", b"urn:test:priv")],
        &Capability::scoped([ikigai_sign::CAP_SIGN]),
    );
    let sig_ds: Dataset = RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(sig.as_bytes())
        .map(|q| q.unwrap())
        .collect();
    let node = sig_ds.iter().next().unwrap().subject.into_owned();
    let NamedOrBlankNode::NamedNode(ctx) = node else {
        panic!("the signature node is a skolem IRI, never a blank node")
    };
    for q in &sig_ds {
        ds.insert(QuadRef::new(q.subject, q.predicate, q.object, &ctx));
    }
    ds.insert(QuadRef::new(
        &ctx,
        NamedNodeRef::new(ABOUT).unwrap(),
        &t,
        &ctx,
    ));
    ds
}

/// How many distinct `sig:Signature` nodes a context graph's non-anchor triples hold.
fn signature_nodes(ds: &Dataset, ctx: NamedNodeRef<'_>) -> usize {
    let mut nodes: Vec<_> = ds
        .quads_for_graph_name(ctx)
        .filter(|q| {
            q.predicate.as_str() == RDF_TYPE
                && matches!(q.object, TermRef::NamedNode(n) if n.as_str() == format!("{}Signature", ikigai_sign::SIG_NS))
        })
        .map(|q| q.subject.to_string())
        .collect();
    nodes.sort();
    nodes.dedup();
    nodes.len()
}

/// What a verifier does, in order. `Err` is a refusal, a sentence that names the graph.
fn verify_dataset(k: &Kernel, trig: &str, key_iri: &str) -> Result<String, String> {
    let ds = parse_trig(trig);
    let about = NamedNodeRef::new(ABOUT).unwrap();
    // 1. Find the context graphs: a named graph C that holds an anchor triple `C ca:aboutGraph T`.
    let mut contexts: Vec<(NamedNodeRef<'_>, TermRef<'_>)> = Vec::new();
    for q in ds.iter().filter(|q| q.predicate == about) {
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
    // 2. Every context names exactly one target.
    for (c, _) in &contexts {
        let anchors = contexts.iter().filter(|(d, _)| d == c).count();
        if anchors != 1 {
            return Err(format!(
                "refused: the context graph <{}> has {anchors} anchor triples, not one",
                c.as_str()
            ));
        }
    }
    // 3. A SIGNATURE context is one whose non-anchor triples hold exactly one sig:Signature node.
    //    Other contexts (a source's metadata, say) are left alone, and nothing they say is attested.
    let signatures: Vec<_> = contexts
        .iter()
        .filter(|(c, _)| signature_nodes(&ds, *c) == 1)
        .collect();
    let [(ctx, target)] = signatures.as_slice() else {
        return Err(format!(
            "refused: expected exactly one signature context graph, found {}",
            signatures.len()
        ));
    };
    // 4. The target must be an IRI naming a graph that is there.
    let Term::NamedNode(target) = target.into_owned() else {
        return Err(format!(
            "refused: the context graph <{}> is about a target that is not an IRI",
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
    // 5. Canonicalize the target's content triples. 6. Hand the context's own triples (the
    //    structural anchor removed) to the existing verifier, with the canonical bytes as the
    //    message. It reads the one sig:Signature node and leaves any other triple alone.
    let canon = canonical_bytes(&ds, target.as_ref())?;
    let sig_nt: String = ds
        .quads_for_graph_name(*ctx)
        .filter(|q| q.predicate != about)
        .map(|q| format!("{} {} {} .\n", q.subject, q.predicate, q.object))
        .collect();
    Ok(call(
        k,
        "urn:sign:verify",
        &[
            ("in", &canon),
            ("sig", sig_nt.as_bytes()),
            ("key", key_iri.as_bytes()),
        ],
        &Capability::root(),
    ))
}

#[test]
fn one_dataset_carries_the_graph_and_its_signature() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    let trig = to_trig(&ds);
    assert!(
        trig.contains("urn:example:record"),
        "the signed graph is in the dataset"
    );
    assert!(
        trig.contains("aboutGraph") && trig.contains("sign#algorithm"),
        "so is its context:\n{trig}"
    );
    // No blank-node graph name: every graph is named by an IRI (the skolem profile).
    assert!(ds
        .iter()
        .all(|q| matches!(q.graph_name, GraphNameRef::NamedNode(_))));
    assert!(
        trig.contains("<urn:sign:sha256:"),
        "the context is named by the signature node: {trig}"
    );
    let verdict = verify_dataset(&k, &trig, "urn:test:pub").unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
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
    let verdict = verify_dataset(&k, &rewritten, "urn:test:pub").unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
}

#[test]
fn a_metadata_context_beside_the_signature_is_left_alone() {
    let k = kernel();
    let mut ds = sign_graph(&k, RECORD, "urn:example:record");
    // ikigai-knowledge's shape: a second context about the same graph, holding source metadata.
    let meta = NamedNodeRef::new("urn:knowledge:source:name:example").unwrap();
    let t = NamedNodeRef::new("urn:example:record").unwrap();
    ds.insert(QuadRef::new(
        meta,
        NamedNodeRef::new(ABOUT).unwrap(),
        t,
        meta,
    ));
    ds.insert(QuadRef::new(
        meta,
        NamedNodeRef::new("http://purl.org/dc/terms/source").unwrap(),
        NamedNodeRef::new("https://example.org/upstream").unwrap(),
        meta,
    ));
    let verdict = verify_dataset(&k, &to_trig(&ds), "urn:test:pub").unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
    // Changing the metadata does not change the verdict: none of it is attested.
    let mut changed = ds.clone();
    changed.insert(QuadRef::new(
        meta,
        NamedNodeRef::new("http://purl.org/dc/terms/title").unwrap(),
        oxrdf::LiteralRef::new_simple_literal("unsigned"),
        meta,
    ));
    let verdict = verify_dataset(&k, &to_trig(&changed), "urn:test:pub").unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
}

#[test]
fn a_target_with_a_blank_node_is_refused() {
    let k = kernel();
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    let trig = to_trig(&ds).replace("<urn:example:run-1>", "_:run");
    let err = verify_dataset(&k, &trig, "urn:test:pub").unwrap_err();
    assert!(
        err.starts_with("refused:")
            && err.contains("urn:example:record")
            && err.contains("blank node"),
        "{err}"
    );
}

#[test]
fn a_structural_triple_in_the_target_is_not_content() {
    let k = kernel();
    let mut ds = sign_graph(&k, RECORD, "urn:example:record");
    // Content triples only (spec.bs lines 125-131): a ca:originalName in the target is not signed.
    let t = NamedNodeRef::new("urn:example:record").unwrap();
    ds.insert(QuadRef::new(
        t,
        NamedNodeRef::new(STRUCTURAL[1]).unwrap(),
        NamedNodeRef::new("urn:example:old-name").unwrap(),
        t,
    ));
    let a = canonical_bytes(&ds, t).unwrap();
    let b = canonical_bytes(&parse_trig(RECORD), t).unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_changed_triple_in_the_target_is_invalid() {
    let k = kernel();
    let trig = to_trig(&sign_graph(&k, RECORD, "urn:example:record"));
    let verdict =
        verify_dataset(&k, &trig.replace("worker-1", "worker-2"), "urn:test:pub").unwrap();
    assert!(
        verdict.starts_with("invalid:") && verdict.contains("content hash mismatch"),
        "{verdict}"
    );
}

#[test]
fn a_context_naming_a_graph_that_is_not_there_is_refused() {
    let k = kernel();
    let mut ds = sign_graph(&k, RECORD, "urn:example:record");
    // Drop the signed graph: the context still says it is about it.
    let gone = NamedNode::new("urn:example:record").unwrap();
    let kept: Dataset = ds
        .iter()
        .filter(|q| q.graph_name != GraphNameRef::NamedNode(gone.as_ref()))
        .map(|q| q.into_owned())
        .collect();
    ds = kept;
    let err = verify_dataset(&k, &to_trig(&ds), "urn:test:pub").unwrap_err();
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
    let err = verify_dataset(&k, RECORD, "urn:test:pub").unwrap_err();
    assert!(err.contains("found 0"), "{err}");
    // A context with two anchors is refused before anything else.
    let ds = sign_graph(&k, RECORD, "urn:example:record");
    let ctx = ds
        .iter()
        .find(|q| q.predicate.as_str() == ABOUT)
        .unwrap()
        .graph_name
        .into_owned();
    let mut two = ds.clone();
    let GraphNameRef::NamedNode(c) = ctx.as_ref() else {
        unreachable!()
    };
    two.insert(QuadRef::new(
        c,
        NamedNodeRef::new(ABOUT).unwrap(),
        NamedNodeRef::new("urn:example:other").unwrap(),
        c,
    ));
    let err = verify_dataset(&k, &to_trig(&two), "urn:test:pub").unwrap_err();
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
    // The profile's own decode: a plain GRAPH ?ctx pattern, no union graph needed.
    let decode = "PREFIX ca: <https://w3id.org/context-associations#> \
        SELECT ?ctx ?p ?o WHERE { ?ctx ca:aboutGraph <urn:example:record> . GRAPH ?ctx { ?ctx ?p ?o } \
        FILTER (!sameTerm(?p, ca:aboutGraph)) }";
    // `?ctx ca:aboutGraph …` outside a GRAPH block needs the union default graph on Oxigraph.
    assert_eq!(rows(decode, true), 5, "four sig: triples plus the rdf:type");
    assert_eq!(
        rows(decode, false),
        0,
        "without the union, Oxigraph's default graph is empty"
    );
    // The spec's Jena name for the union graph is just another graph name to Oxigraph.
    let jena = "PREFIX ca: <https://w3id.org/context-associations#> \
        SELECT * WHERE { GRAPH <urn:x-arq:UnionGraph> { ?c ca:aboutGraph ?t } }";
    assert_eq!(rows(jena, true), 0, "Oxigraph has no urn:x-arq:UnionGraph");
    // One hop with every pattern inside GRAPH works on any store, union or not. The spec's
    // `ca:aboutGraph*` closure crosses graphs and needs a union default graph here too.
    let portable = "PREFIX ca: <https://w3id.org/context-associations#> \
        SELECT ?ctx ?p ?o WHERE { GRAPH ?ctx { ?ctx ca:aboutGraph <urn:example:record> . ?ctx ?p ?o } \
        FILTER (!sameTerm(?p, ca:aboutGraph)) }";
    assert_eq!(rows(portable, false), 5);
    // And the target's own triples: the other half of "this graph and everything said about it".
    assert_eq!(
        rows(
            "SELECT * WHERE { GRAPH <urn:example:record> { ?s ?p ?o } }",
            false
        ),
        3
    );
}
