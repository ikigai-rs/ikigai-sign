//! Design spike for ledger #5028 (docs/design/context-associations.md). Nothing here is shipped
//! API: it shows that ONE TriG dataset can carry a signed graph and, beside it, a context graph
//! holding `<ctx> ca:aboutGraph <target>` with the `sig:` triples, the signature taken over the
//! target graph's RDFC-1.0 canonical form, and that the existing `urn:sign:sign` and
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
use oxrdf::dataset::{CanonicalizationAlgorithm, CanonicalizationHashAlgorithm};
use oxrdf::{Dataset, GraphNameRef, NamedNode, NamedNodeRef, NamedOrBlankNode, QuadRef, Term};
use oxrdfio::{RdfFormat, RdfParser, RdfSerializer};
use std::sync::Arc;

const ABOUT: &str = "https://w3id.org/context-associations#aboutGraph";

const K1_PRIV: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIEIW/m80W4IrD82k3Mos0l4aeyfOkZMMZXqEYt6jpawc\n\
-----END PRIVATE KEY-----\n";
const K1_PUB: &str = "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAa9JuLzyLESJBF9LPZZ4RJk13iu5OhgKvLRQ3q0oQ4pE=\n\
-----END PUBLIC KEY-----\n";

/// The record to sign: one named graph with a blank node and a literal that needs escaping.
const RECORD: &str = r#"
@prefix ex: <urn:example:> .
<urn:example:record> {
  _:run ex:worker "worker-1" ; ex:note "two\nlines" .
  ex:item-5028 ex:result _:run .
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

/// The target graph's RDFC-1.0 canonical N-Quads (as a default graph, so the graph's name is a
/// locator and not part of what is signed): blank nodes relabeled `c14n0…`, lines sorted.
fn canonical_bytes(ds: &Dataset, target: NamedNodeRef<'_>) -> Vec<u8> {
    let mut g = Dataset::new();
    for q in ds.quads_for_graph_name(target) {
        g.insert(QuadRef::new(
            q.subject,
            q.predicate,
            q.object,
            GraphNameRef::DefaultGraph,
        ));
    }
    g.canonicalize(CanonicalizationAlgorithm::Rdfc10 {
        hash_algorithm: CanonicalizationHashAlgorithm::Sha256,
    });
    let mut lines: Vec<String> = g
        .iter()
        .map(|q| format!("{} {} {} .\n", q.subject, q.predicate, q.object))
        .collect();
    lines.sort();
    lines.concat().into_bytes()
}

/// Sign `target` and return the dataset with the context graph added. The context graph is named
/// by the signature node, a skolem IRI (`urn:sign:sha256:<hash of the signature value>`).
fn sign_graph(k: &Kernel, trig: &str, target: &str) -> Dataset {
    let mut ds = parse_trig(trig);
    let t = NamedNode::new(target).unwrap();
    let canon = canonical_bytes(&ds, t.as_ref());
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

/// What a verifier does, in order. `Err` is a refusal, a sentence that names the graph.
fn verify_dataset(k: &Kernel, trig: &str, key_iri: &str) -> Result<String, String> {
    let ds = parse_trig(trig);
    let about = NamedNodeRef::new(ABOUT).unwrap();
    // 1. Find the context graphs: a named graph C that holds an anchor triple `C ca:aboutGraph T`.
    let mut contexts = Vec::new();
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
    let [(ctx, target)] = contexts.as_slice() else {
        return Err(format!(
            "refused: expected exactly one context graph, found {}",
            contexts.len()
        ));
    };
    // 2. The context must name exactly one anchor, and the target must be a graph that is there.
    let anchors = ds
        .quads_for_graph_name(*ctx)
        .filter(|q| q.predicate == about)
        .count();
    if anchors != 1 {
        return Err(format!(
            "refused: the context graph <{}> has {anchors} anchor triples, not one",
            ctx.as_str()
        ));
    }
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
    // 3. Canonicalize the target. 4. Hand the context's own triples (the structural anchor
    //    removed) to the existing verifier, with the canonical bytes as the message.
    let canon = canonical_bytes(&ds, target.as_ref());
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
fn the_signature_survives_a_reserialization_that_relabels_blank_nodes() {
    let k = kernel();
    let trig = to_trig(&sign_graph(&k, RECORD, "urn:example:record"));
    // Rename every blank node label in the text: RDFC-1.0 makes the bytes the same.
    let relabeled = trig.replace("_:", "_:zz");
    let verdict = verify_dataset(&k, &relabeled, "urn:test:pub").unwrap();
    assert!(verdict.starts_with("valid:"), "{verdict}");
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
    assert!(err.contains("exactly one context graph, found 2"), "{err}");
}

#[test]
fn the_decode_query_runs_on_oxigraph_without_a_union_graph() {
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
    // The same question with every pattern inside GRAPH works on any store, union or not.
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
