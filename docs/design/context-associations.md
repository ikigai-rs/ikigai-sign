# One signed dataset: RDF Context Associations beside byte signatures

Design spike, ledger #5028 (from the evaluation in ledger #5025). Status: **proposal, nothing shipped.**
Written 2026-12-16, revised 2026-12-17 and 2026-12-23 after two reviews. It answers five questions and ends with the decisions that are Brian's. The
only code is a test, `tests/context_association_spike.rs`, which proves the core of the design;
nothing here is published or posted upstream.

## Summary

- **Yes, one TriG dataset can carry both.** A named graph holds the signed record. A second named
  graph, the context graph, holds `<ctx> ca:aboutGraph <target>` and the `sig:` triples. The
  signature is taken over the RDFC-1.0 canonical N-Quads of the target graph's content triples,
  from `ikigai-rdf`'s `canonicalize_dataset`, the family's one implementation. The prototype
  signs and verifies that way through the **unchanged** `urn:sign:sign` and `urn:sign:verify`.
  Graph signing is "byte signing over canonical bytes, plus a container that says which graph".
  It is **not** a Data Integrity proof and does not interoperate with `eddsa-rdfc-2022`
  verifiers; that route exists through `ikigai-credential` (Q2).
- **Add it as a second mode; do not replace byte signing.** Byte signing is the only mode a
  stranger can check with `sha256sum` and `openssl`. Existing receipts keep verifying because
  their code path does not change.
- **Skolem everywhere.** The signature node is already a skolem IRI (`urn:sign:sha256:<hex>`),
  and the profile names each context graph with a skolem IRI of its own,
  `urn:sign:context:sha256:<hex>`, hashed from the signature node AND the target graph's name.
  The signed graph may hold no blank nodes at all, as in `ikigai-credential`. A one-hop decode
  query runs on Oxigraph; the spec's own form, and its `ca:aboutGraph*` closure, need a union
  default graph (see Q3).
- **Second consumers:** `ikigai-knowledge` gains the most and cheaply: a metadata context
  beside a signature context verifies, and many signed graphs share one dataset, each verified
  by `graph=` (both tested). `ikigai-log` should keep
  its seals as they are, for a reason that is the log's own design.
- **Spec drift is real and verified:** `ca.ttl` 0.1.0 defines none of the spec's structural
  terms. Pin the spec by commit, and pin the IRIs we use in our own tests.

## Sources

Read on 2026-12-16. Pins are what I saw, not what is guaranteed to stay.

| Source | What I used | Pin |
|---|---|---|
| Context Associations spec, `spec.bs` in `KNowledgeOnWebScale/rdf-context-associations` | Terms, the exactly-one-anchor rule, blank-node recommendation, skolem encoding, decode and querying queries | `main` at `dc629a83ebd034ce4ddbd840ea5fda0b15346b1d`, committed 2026-05-22T09:01:21Z, the merge of KNowledgeOnWebScale/rdf-context-associations#7 titled "V2". The file has no version or date field of its own; "v2" is that pull request's name. Spec status `LD`, editor's draft `https://w3id.org/context-associations`. |
| Vocabulary file `ca.ttl` | What the published vocabulary defines | `https://w3id.org/context-associations` content-negotiates to `rdf-context-associations-vocabulary` `ca.ttl`, `owl:versionInfo "0.1.0"`, `dcterms:modified "2025-03-03"`. Repository head `fada5d2c5f1d9e7c2034fec88c6235d88325d0ce`, 2025-05-27. |
| Trust Envelope spec, `spec.bs` in `KNowledgeOnWebScale/TrustEnvelope` | Its statement about signing | Head `c3d0074c05b5f343cb71c743721c95fd3186ef18`, 2026-12-16. License CC-BY-SA-4.0 (GitHub license field; `LICENSE.TXT` present). I did not verify the "version 0.1" in the item. |
| `ikigai-sign` `README.md`, `src/lib.rs`, `src/vocabulary.ttl`, `tests/audit_857.rs` | Byte-signing behavior, the verifier's one-node rules | This branch, from `main` at `2fadb58` |
| `ikigai-rdf` 0.7.0 (crates.io), `src/rdfc.rs` | `canonicalize_dataset`: canonical N-Quads, 10,000-quad and 64-blank-node caps, refuses triple terms, tested against the W3C rdfc10 vectors | The published 0.7.0 crate source |
| `ikigai-credential`, `crates/ikigai-credential/src/lib.rs` and `src/resource.rs` | `hash_data` (lib.rs lines 114-120): SHA-256 of the canonical proof configuration, then SHA-256 of the canonical document; `issue` (lib.rs lines 144-148) refuses a document with a blank node and takes a JSON-LD document; resource.rs lines 1007-1014 build `created`, `verificationMethod` and `proofPurpose` for a kernel-resolved issuer key; its verifier resolves `did:key` through `ikigai_sign::multikey::did_key_resolve` (resource.rs line 39 and lines 1114-1123) | `main` at `ca2fb4415f9d5970ec8ea1116b061811648b405f`, read 2026-12-16 and again 2026-12-23 |
| W3C Data Integrity EdDSA Cryptosuites (vc-di-eddsa), section 3.2.4, hashing for `eddsa-rdfc-2022` | What that suite signs | Cited from the review of this pull request and matched against `ikigai-credential`'s `hash_data`; I did not re-read the W3C text for this revision |
| `ikigai-log`, `ikigai-knowledge` READMEs | Second consumers | Public `main` as read through the GitHub API on 2026-12-16. I read READMEs only, not their code. |

**Licensing.** The Context Associations repository has no `LICENSE` file and GitHub reports no
license (checked: HTTP 404 on `LICENSE`, empty license field). So we may implement the idea and
use its IRIs, but this note and our code do not copy the spec's text, queries or examples. The
queries in the test are written for this profile, not transcribed. The Trust Envelope spec is
CC-BY-SA-4.0; this note only paraphrases and cites it.

**What the Trust Envelope spec actually says.** It does not define signing over context
associations. It describes three signatures (envelope, data provenance, policy provenance) over
selections of triples, with example `sign:` terms in `https://example.org/signature#` (not our
`sig:` namespace), and says that to make the selection explicit in software, "one potential
solution for this purpose is using RDF context associations". So "expects to use" in the item
is a fair reading of an open suggestion, not a commitment. Its `sign:target` plays the role of
`ca:aboutGraph`; if they ever define it, mapping `sign:`/`sig:` is a small job on either side.

## Q1. One dataset

### The shape

```trig
# Written for this note. ex: terms are illustrative.
<urn:example:record> {
  <urn:example:run-1> <urn:example:worker> "worker-1" .
  <urn:example:item-5028> <urn:example:result> <urn:example:run-1> .
}
<urn:sign:context:sha256:7c1e…> {
  <urn:sign:context:sha256:7c1e…> <https://w3id.org/context-associations#aboutGraph> <urn:example:record> .
  <urn:sign:sha256:dfea…> a sig:Signature ;
      sig:algorithm "Ed25519" ; sig:signer "…" ; sig:value "…" ;
      sig:contentHash "sha256:bc99…" ;
      sig:canonicalization "RDFC-1.0" .
}
```

**The context graph's name** is `urn:sign:context:sha256:<hex>`, where `<hex>` is the lowercase
hexadecimal SHA-256 of this preimage, exactly: the UTF-8 bytes of the signature node's IRI, one
line feed (0x0A), then the UTF-8 bytes of the target graph's IRI, both without angle brackets. An
IRI cannot contain a line feed (RFC 3987), so the preimage splits one way only. Pinned in the test
`the_context_name_is_the_defined_preimage` against `sha256sum` (GNU coreutils 9.4):
`urn:sign:sha256:aa` and `urn:example:record` give
`urn:sign:context:sha256:24338046b7118df10bb95a74ff497f536e1dc530f21a105dcdcd9a5bcba5802a`.

The signature node keeps today's name, `urn:sign:sha256:<hex of sig:value>`. Why the target is in
the context's name: the signature covers content only (decision 2) and is deterministic, so the
same content signed by the same key under two graph names gives one signature node. Named by the
signature node alone, the two context graphs would be one graph with two anchors, which step 2
refuses. Named from both, they stay two graphs, one anchor each, and each verifies (test
`one_record_under_two_graph_names_gives_two_contexts_that_each_verify`). The spec's rule that the
anchor's subject is the context graph's own name still holds by construction.

### What is signed

The target graph's **content triples**, as a default graph, canonicalized with RDFC-1.0 (SHA-256)
by `ikigai_rdf::canonicalize_dataset`, which returns canonical N-Quads. Content triples are the
spec's `CT(G)`: every triple whose predicate is not one of its structural predicates
(`ca:aboutGraph`, `ca:originalName`; spec.bs lines 107-114 and 125-131). So a graph name is never
signed. The verifier does not rely on that filter alone: it **refuses** a dataset that carries
`ca:originalName` (step 2) and a target that is itself a context graph, because chained contexts
are out of this profile (step 4, D1). In a dataset that verifies, then, the content triples of
the target are all of its triples. Those bytes go to the existing signer as `in`. The signature
graph is today's five triples plus `sig:canonicalization "RDFC-1.0"` (B3): same algorithms, same
cryptographic verifier.

The target may hold **no blank nodes** (decision 10). `ikigai-credential` refuses a document with
a blank node because everything it emits is skolemized (`issue`, `src/lib.rs` lines 144-148), and
ikigai emits no blank nodes anywhere; the profile adopts the same rule. With no blank nodes,
RDFC-1.0 reduces to canonical N-Quads escaping and sorting, and the blank-node "dataset
poisoning" cost cannot arise. `ikigai-rdf` still bounds input at 10,000 quads.

The target's **name is not signed** (decision 2). A graph name is a locator that moves when a
dataset is merged or renamed, which is what `ca:originalName` exists for. What is attested is
the content. The verdict should say which graph it verified, by name, so a reader is told.

### What a verifier does

`urn:sign:verify-graph` takes the TriG dataset as `in`, the caller's `key`, and an optional
`graph=<iri>` naming the target to verify. The prototype's `verify_dataset` runs these steps in
this order, and each refusal below has a test.

1. **Parse** the TriG. A parse failure is a refusal that names the problem.
2. **Find the context graphs and check the profile's shape.** A context graph is a named graph
   `C` holding a triple `C ca:aboutGraph T`. Refuse: an anchor in the default graph; an anchor
   whose subject is not its graph's own name; a context graph with more than one anchor (naming
   it); and **any `ca:originalName` triple anywhere in the dataset**, because this profile never
   relabels a graph and does not guess at a relabeling another producer made (decision 4). The
   canonicalization rule would skip `ca:originalName` as structural; the verifier refuses it
   instead, so a relabeled dataset never verifies silently.
3. **Pick the target and its one signature context.** A *signature context* is a context graph
   whose triples type at least one node `sig:Signature`. Every other context, such as a source's
   metadata from `ikigai-knowledge`, is ignored and is not attested. Signature contexts are
   counted **per target**, not per dataset:
   - With `graph=<T>`, the target is `T`.
   - Without `graph=`, the target is the one graph the dataset's signature contexts are about.
     If they are about no graph, refuse: `no signature context graph in this dataset`. If they
     are about two or more graphs, refuse, list them and ask for `graph=`; the verifier never
     picks one for the caller.
   - Then require **exactly one** signature context about `T`. None is refused (`0 signature
     context graphs are about <T>`), and so are two or more, with the count: several signers over
     one target are deferred (D1).
4. **Check the target.** `T` must be an IRI; it must be a graph in this dataset (otherwise:
   `refused: the context graph <C> is about <T>, which is not a graph in this dataset`); it must
   hold **at least one content triple**, since a graph of only structural triples canonicalizes
   to nothing and an empty message would verify trivially; and it must **not itself be a context
   graph** (it holds no anchor of its own), because chained contexts are out of profile (D1).
5. **Canonicalize** `T`'s content triples with `ikigai_rdf::canonicalize_dataset`. Refuse if one
   holds a blank node, naming `T` (decision 10); its own refusals (size caps, triple terms) are
   reported as refusals that name `T`.
6. **Check `sig:canonicalization`, then the signature.** The signature node in `C` must carry
   `sig:canonicalization "RDFC-1.0"` exactly once. **Absent** is refused: graph mode was never
   shipped without it, so a signature node with no value is not a graph-mode signature (a byte
   receipt is checked with `urn:sign:verify` against its bytes). **Unknown** (any other value) is
   refused, naming the value, never assumed to be RDFC-1.0, as an unknown digest tag is today.
   Two values are refused. Then remove the anchor from `C` and hand what is left, the canonical
   bytes as `in`, and the **caller's** key to the existing verification. Everything it already
   refuses, it still refuses: two `sig:Signature` nodes in `C` (step 3 kept that context, so this
   is where it is reported, never skipped), a `sig:` field on another subject, a repeated field,
   high-S, a key of the wrong algorithm. The existing verifier itself skips
   `sig:canonicalization` (`src/lib.rs` lines 893-895), which is why this step checks it first.
7. **Report** `valid:` or `invalid:` first, as now, followed by the name of the graph it
   checked, `(graph <T>)`.

The key still never comes from the dataset. **Nothing in a context graph is attested** except
the signature fields themselves: not the anchor (so the graph's name, decision 2), not any other
triple in the signature context, and nothing in any other context. A verdict says the content of
`T` was signed by the key; a reader who wants metadata attested signs it as a graph of its own.
`sig:canonicalization` is not signed either: it says how to rebuild the message, so while
RDFC-1.0 is the only value a verifier knows, changing or removing it can only make verification
refuse, never pass over other content.

### What the prototype showed

`tests/context_association_spike.rs`, 16 tests, all passing under `cargo test` (run 2026-12-23):

| Test | Shows |
|---|---|
| `one_dataset_carries_the_graph_and_its_signature` | Sign, serialize to TriG, parse, verify: `valid:`, naming the graph. Every graph name is an IRI; the context graph has its own `urn:sign:context:sha256:` name and the signature node keeps `urn:sign:sha256:`. |
| `the_context_name_is_the_defined_preimage` | The context name's preimage, pinned against `sha256sum`; one signature about two targets gives two names. |
| `the_signature_survives_a_reserialization` | The same dataset written again with prefixes (different bytes) still verifies. Byte signing could not do this. |
| `one_record_under_two_graph_names_gives_two_contexts_that_each_verify` | One content under two graph names, signed with one key in one dataset: one signature node, two context graphs, each verifies with `graph=`; without `graph=` it is refused and asks for one. |
| `two_signed_graphs_of_different_content_each_verify_by_graph` | Two signed graphs in one dataset each verify by `graph=`; changing one makes only that one `invalid:`; `graph=` naming an unsigned graph is refused (step 3). |
| `a_metadata_context_beside_the_signature_is_left_alone` | A second, knowledge-style context about the same graph does not cause a refusal, and adding a triple to it leaves the verdict `valid:`: it is not attested. |
| `a_target_with_a_blank_node_is_refused` | Step 5's blank-node refusal, naming the graph. |
| `a_dataset_carrying_original_name_is_refused` | Step 2: `ca:originalName` is refused, though it would not change the canonical bytes. |
| `a_target_that_is_itself_a_context_graph_is_refused` | Step 4: a signature over a graph that holds its own anchor (a chain) is refused. |
| `a_target_with_no_content_triples_is_refused` | Step 4: a target whose only triple is structural is refused before it canonicalizes to nothing. |
| `an_absent_or_unknown_canonicalization_is_refused` | Step 6: no `sig:canonicalization`, and `"URDNA2015"`, each refused. |
| `a_context_with_two_signature_nodes_is_refused_by_the_existing_verifier` | Step 6: a signature context holding two `sig:Signature` nodes is kept by step 3 and refused by the existing verifier. |
| `a_changed_triple_in_the_target_is_invalid` | `worker-1` to `worker-2` gives `invalid:` with `content hash mismatch`. |
| `a_context_naming_a_graph_that_is_not_there_is_refused` | The absent-target refusal in step 4, naming the graph. |
| `a_dataset_with_no_context_or_two_anchors_is_refused` | No signature context, and a context with two anchors, refused. |
| `the_one_hop_decode_query_runs_on_oxigraph` | Q3 below. |

Canonicalization is `ikigai-rdf` 0.7.0 (`default-features = false`), a dev-dependency here; the
direct `oxrdf` `rdfc-10` dev-dependency of the first draft is gone.

### What the prototype does **not** show

- The canonical form is `ikigai-rdf`'s, tested there against the W3C rdfc10 vectors. This
  spike adds no vector tests of its own, and needs none: it does not reimplement anything.
- `ikigai-rdf` as a **normal** dependency was checked by hand on 2026-12-16 (temporarily added
  to `[dependencies]`, then reverted): `cargo check --lib --target wasm32-unknown-unknown` and
  `cargo +1.89 check --lib` both pass with this crate's existing getrandom pins. CI has not
  run that configuration; B1 makes it a gate.
- Several signature contexts about one target are refused (D1), not chosen among.
- Everything ran on Oxigraph 0.5.14's in-memory store and `oxrdfio`'s TriG only; no other store
  or parser.
- The refusals are test wording, not shipped wording (B5).

## Q2. Coexistence

**Keep both.** Byte mode stays the default and the interoperable one: its README procedure
checks a receipt with `shasum` and `openssl` and no RDF at all. Graph mode is for records that
are graphs and will be merged, re-serialized and queried, where bytes are the wrong thing to
sign (the prototype's reserialization test is the whole argument). Replacing byte mode would remove
the only ordinary-tools check, and it would break the receipts people already hold.

Properties of the second mode that keep it cheap and safe:

- **One cryptographic path.** Graph mode calls the same signer and verifier on canonical bytes,
  and the same canonicalization as `ikigai-credential`. No new algorithm, no change to Ed25519,
  ES256 or ML-DSA behavior.
- **The mode is visible in the data.** A dataset has an anchor; a byte receipt does not. I
  recommend also a `sig:canonicalization "RDFC-1.0"` literal on the signature node (B3), so a
  reader of the signature alone knows what its bytes were. **An old verifier accepts it and
  ignores it:** `parse_sig_graph` skips every predicate that is not `rdf:type` or a signature
  field (`src/lib.rs` lines 893-895), and README line 125 says other triples are left alone.
  So the literal is never checked by an old release; the graph verifier requires it and refuses
  an absent or unknown value (step 6).
- **Graph mode is not a Data Integrity proof.** `eddsa-rdfc-2022` does not sign canonical
  bytes: it signs SHA-256 of the canonical proof configuration followed by SHA-256 of the
  canonical document (vc-di-eddsa section 3.2.4; `ikigai-credential`'s `hash_data`, `src/lib.rs`
  lines 114-120). A graph-mode signature therefore does not verify under that suite, and an
  `eddsa-rdfc-2022` proof does not verify here. The draft of this note claimed otherwise; that
  was wrong.
- **Byte and graph receipts over the same bytes coincide.** Canonical N-Quads signed as a byte
  receipt and the same graph signed in graph mode give the same signature, because the bytes are
  the same. Both attest the same statements, so this is not an attack, and it is useful: with
  `urn:sign:canonical` (B4) showing the canonical bytes, a graph receipt is checked by the
  README's `shasum` and `openssl` procedure like any byte receipt. That, not interoperability,
  is why I recommend no domain-separation label (decision 3).

**Three ways to sign a graph, and a recommendation.**

| Option | Gains | Costs |
|---|---|---|
| A. `sig:` graph mode in this crate (this note) | One vocabulary and one verifier for both modes; checkable with ordinary tools from the canonical bytes; fits Context Associations directly | Only ikigai verifies it |
| B. A Data Integrity proof, `eddsa-rdfc-2022`, issued through `ikigai-credential` (which already signs through `ikigai-sign`), placed in the context graph | Any Data Integrity verifier checks it. The key-identity part exists: `ikigai-credential` already builds `created`, `verificationMethod` and `proofPurpose` for a kernel-resolved issuer key (`src/resource.rs` lines 1007-1014), its verifier accepts `did:key`, and this crate has `did_key_encode` and `did_key_resolve` (README, "Multibase, Multikey and did:key") | For a graph that is not a credential it would still need: the graph as a JSON-LD document, since `issue` takes JSON-LD and its canonical form is of that document, not of a TriG named graph; a general "secure this graph" endpoint, since the credential resource issues Open Badges credentials only; a `did:key` (or configured DID) for a signer that is not a credential issuer. It is Ed25519 only, where `sig:` also has ES256 and ML-DSA-65; `created` makes the proof non-deterministic; and the proof is Data Integrity's own graph, so Context Associations wraps it rather than containing it |
| C. Both | Each where it fits | Two formats for one claim |

Recommended: **A now, B on demand** (decision 11). A is small; keeps this crate's single
verifier for both modes; covers every algorithm this crate signs with, not Ed25519 alone; stays
deterministic, so one content and one key give one signature; and stays checkable with
`sha256sum` and `openssl` from the canonical bytes. B already exists for credentials; when a consumer
outside ikigai needs to verify a signed graph, issue a Data Integrity proof through
`ikigai-credential` and carry it in a context graph, rather than teaching this crate a second
proof format (deferral D8).

## Q3. Skolem names and the decode query

**The profile.** Every graph name in an ikigai signed dataset is an IRI, never a blank node.
The spec recommends blank-node graph names to avoid unintended merges across unrelated datasets,
and lets implementations skolemize. ikigai emits no blank nodes for names, and a signature over
content that moves between stores wants a name a verifier and a human can quote. So:

- The context graph is named `urn:sign:context:sha256:<hex>`, the SHA-256 of the signature
  node's IRI, a line feed and the target's IRI (Q1, "The shape", gives the exact preimage). It
  is unique per (signature, target): the signature node is unique per (message, key) by the
  argument README makes for it, and the target's name tells apart one content signed under two
  graph names. The signature node keeps its own name, `urn:sign:sha256:<hex of sig:value>`.
- The target keeps whatever IRI its producer gave it. A producer with only a blank-node graph
  mints a skolem IRI first (`urn:…`) and the dataset carries that.
- Blank nodes **inside** the target graph are refused too (decision 10), as `ikigai-credential`
  refuses them. A producer skolemizes before it signs. This also removes the RDFC-1.0
  blank-node poisoning cost from the open verifier.
- The profile does not emit `ca:originalName`, because it never relabels a name (decision 4).
  The verifier refuses a dataset that carries it, from any producer, rather than guess (step 2),
  until D2.

**Oxigraph.** Checked with `oxigraph` 0.5.14 (in-memory store) in the last test above:

| Query form | Oxigraph result |
|---|---|
| Anything naming `GRAPH <urn:x-arq:UnionGraph>`, which is how the spec's querying form writes Jena's union graph | **Returns nothing.** Oxigraph has no such graph; the IRI is just an empty named graph. |
| A pattern `?ctx ca:aboutGraph <T>` outside any `GRAPH` block | Matches only if the evaluator is told to treat the default graph as the union (`set_default_graph_as_union`); with the default setting it matches nothing. |
| Every pattern inside `GRAPH ?ctx { … }` | Works on Oxigraph with and without the union default graph; returned the six triples of the signature context (the anchor filtered out). Not run on any other store. |

So the profile's decode query is written with all patterns inside `GRAPH ?ctx`, for "everything
said about this graph", and a plain `GRAPH <T> { ?s ?p ?o }` for the graph itself. That is
**one hop only**: it finds the contexts directly about `T`. The spec's closure
(`ca:aboutGraph*`, spec.bs lines 206-219) follows anchors across graphs, so on Oxigraph it too
needs the union default graph (`set_default_graph_as_union`), as Jena needs
`urn:x-arq:UnionGraph`. The profile has no chains (D1), so one hop is all it needs. I did not run
Jena. I also did not
run the spec's own decode CONSTRUCT queries (they are written for a dataset with `ca:originalName`,
which this profile does not emit).

## Q4. Second consumers

**`ikigai-knowledge` (per-source metadata): yes, and it gains the most.** Today a source is a
Turtle file about `urn:knowledge:source:name:{name}` with `dcterms:` terms, and the README says
its terms "are not settled yet" and that it allows no blank nodes, which already fits the skolem
profile. The ledger's graphs are named `urn:iki:ledger:graph:{name}`. A context graph per ingested
graph would hold the source, its authority, its lift; a signature lives in its own context
beside it. One decode then answers "this graph and everything said about it", and the verifier
picks out the signature context and ignores the metadata one (test
`a_metadata_context_beside_the_signature_is_left_alone`). The metadata is not attested by that
signature; if a source's metadata must be signed, it is a graph of its own with its own
signature context. A knowledge dataset holds many graphs, so signature contexts are counted
per target and the caller names the graph with `graph=` (step 3; test
`two_signed_graphs_of_different_content_each_verify_by_graph`). Gains: a citation can name the signer of
the graph it cites, and the disagreement display can say who vouches for each side. Untested:
how knowledge reads graphs under its narrow `urn:cap:store:read:graph:<iri>` grants. A context
graph is another graph and needs its own grant, which is the right behavior but must be designed.

**`ikigai-log` (seals): do not change the seals.** A segment is a text file whose seal covers its
lines (`#seal 1-2 sha256:… Ed25519:…`), chained by `@prev`; the log is greppable by design, and
the seal's bytes are the lines, not a graph. The segment's RDF is a derived view. Signing the
derived graph would make the seal depend on the transrepresentation, which can change when the
mapping data changes. What it can gain, optionally, is a context graph about the segment graph
(`urn:log:{segment}`) that says which seal covers it, so the same decode lists a segment and its
seal. That is a convenience, not an integrity change, and I would not build it until knowledge's
use is working (deferral D3).

## Q5. Spec drift

**Verified.** `ca.ttl` 0.1.0 (`dcterms:modified 2025-03-03`) defines `ca:includes`,
`ca:GraphIdentifier` and `ca:GraphUnion`. It does **not** define `ca:aboutGraph`,
`ca:originalName` or `ca:DefaultGraph`, which the v2 spec lists as its closed set of structural
predicates. The spec also uses `ca:sourceGraphName` once in non-normative import guidance, which
looks like a slip for `ca:originalName`, and its encode query uses a different example namespace
than the w3id one. So the vocabulary file lags the spec by over a year and the spec is not
self-consistent.

**How to pin:**

1. Record the spec as **repository, file, commit and date**: `spec.bs`, `dc629a83…`,
   2026-05-22, in this note's Sources table and in a `## Pins` block of `src/vocabulary.ttl`'s
   comment when graph mode ships. A commit, not "v2", because the file carries no version.
2. Use exactly **one** term from it, `ca:aboutGraph` at
   `https://w3id.org/context-associations#aboutGraph`, and define nothing in that namespace
   ourselves. If the vocabulary never catches up, we still use the spec's IRI and say so.
3. Keep a test that fails when our IRI changes: the spike's constant is the single place.
4. **When it changes:** a check-by date (below) compares the pinned commit with `main`. If
   `ca:aboutGraph`'s definition, the exactly-one-anchor rule, or the namespace changed, treat
   that as a profile version bump (`sig:` graph mode v2) and keep verifying v1 datasets. If only
   prose changed, update the pin date. Never follow upstream automatically: a signature
   verifier that changes meaning silently is a bug.
5. Do not post, file or comment upstream about the vocabulary gap without Brian's say
   (decision 8).

## Resource map

| Resource | Kind | Capability | In and out | Status |
|---|---|---|---|---|
| `urn:sign:sign` | Source | `urn:cap:sign` | bytes + `key` to a signature graph | Exists, unchanged |
| `urn:sign:verify` | Source | open | bytes + `sig` + `key` to a verdict | Exists, unchanged |
| `urn:sign:sign-graph` (proposed) | Source | `urn:cap:sign` | TriG `in`, `graph=<iri>`, `key` to the TriG dataset with the context graph added | Proposed |
| `urn:sign:verify-graph` (proposed) | Source | open | TriG `in`, `key`, optional `graph=<iri>` naming the target to a verdict that names the graph; without `graph=`, the dataset's signature contexts must all be about one graph, or it is refused and asks for `graph=` | Proposed |
| `urn:sign:canonical` (proposed) | Source | open | TriG `in`, `graph=<iri>` to the canonical N-Quads, `text/plain` | Proposed, so a person can see exactly what was signed |
| Signature graph (`sig:`) | Vocabulary | none | five triples, plus optional `sig:canonicalization` | Exists; one term proposed |
| Context association | Data | none | `<ctx> ca:aboutGraph <target>` | Spec's term, not ours |

## Build items

| # | Item | Notes |
|---|---|---|
| B1 | Use `ikigai-rdf` (`canonicalize_dataset`) as a **normal** dependency, `default-features = false`; check wasm32 and MSRV in CI | Checked by hand for this spike (see "does not show"); its caps and triple-term refusal are the verifier's bounds. Map its errors to refusals that name the graph. As a normal dependency it is part of this crate's public build, so when `ikigai-rdf` moves to its next 0.x line (0.8), `ikigai-sign` needs a release to follow it |
| B2 | The profile's input rules: no blank node in the target, content triples only, no `ca:originalName`, no chained target, at least one content triple, exactly one signature context **per target** chosen by `graph=` | As in the prototype, verifier steps 2 to 5 |
| B3 | `sig:canonicalization "RDFC-1.0"` on the signature node; a test that the current verifier accepts and ignores it and the graph verifier requires it, refusing absent and unknown values | Update `src/vocabulary.ttl` and its conformance test. Old releases ignore it (`src/lib.rs` 893-895) |
| B4 | `urn:sign:sign-graph`, `urn:sign:verify-graph` (with `graph=`), `urn:sign:canonical`; the context-graph name from the signature node and the target | Verifier steps 1 to 7 above, each refusal with its test, as the prototype has them |
| B5 | An `ACCESSIBILITY.md` update for the new refusals and verdict wording | Required by that file before any such change |
| B6 | README section: when to use which mode, and what a graph receipt does not prove | Same "does not prove" list as byte mode, plus: the graph name and every context triple are not signed |
| B7 | Carry the prototype's refusal tests into the shipped suite, among them a dataset from another producer carrying `ca:originalName` (step 2) | The prototype's `a_dataset_carrying_original_name_is_refused` is the model |

## Deferrals

| # | Deferred | Trigger | Check by |
|---|---|---|---|
| D1 | Several signers over one target in one dataset (refused today, step 3), and chained contexts (a signature over a context graph, refused today, step 4) | A second signer actually needs it, for example co-signed records | 2027-06-16 |
| D2 | Following the spec's own encode and decode queries, with `ca:originalName` | A consumer hands us a dataset from another producer | 2027-06-16 |
| D3 | A context graph for `ikigai-log` segments | Knowledge's use is working and someone asks for seal-with-segment in one query | 2027-06-16 |
| D4 | Signing the graph's name as well as its content | A case where a renamed graph misleads a reader | 2027-06-16 |
| D5 | Re-check the spec and `ca.ttl` against the pin | The date | 2027-03-16 |
| D6 | Trust Envelope mapping (`sign:target` to `ca:aboutGraph`) | The group defines signing, or Brian asks | 2027-03-16 |
| D7 | Streaming a large graph through canonicalization | A graph over `ikigai-rdf`'s 10,000-quad cap that must be signed | 2027-06-16 |
| D8 | Graph signatures as Data Integrity proofs through `ikigai-credential` (option B) | A verifier outside ikigai must check a signed graph | 2027-06-16 |

## Upgrade from older versions

- **Existing receipts verify unchanged.** Graph mode adds endpoints and does not touch
  `urn:sign:verify`. This branch's change to the crate is dev-dependencies and a test; the full
  suite passes with it. Receipts signed before 0.2.0 (untagged digest) and
  before 0.2.1 (bare `urn:sign:<hex>` node name) keep verifying as README says.
- **Nothing to migrate.** A byte receipt is never rewritten into a graph one: the key signed
  those bytes, and a new signature would need the signing key.
- **Older verifier, newer dataset.** A verifier from before graph mode, given a TriG dataset as
  its `sig`, should refuse because TriG is not Turtle. This was not run; B4 adds the test (an
  old release's refusal can be checked by feeding it the dataset).
- **Older consumer, newer signature graph.** The signature graph inside a context is today's
  five triples plus `sig:canonicalization` (B3). The current verifier accepts it and ignores it:
  it skips every predicate that is not a signature field (`src/lib.rs` lines 893-895; README
  line 125). The prototype already relies on that: every `valid:` verdict in it comes from the
  unchanged `urn:sign:verify` handed a signature node that carries the term. B3's test pins it
  in the library's own suite, and the README says it.
- **Versions.** Graph mode is additive, and additive work under 0.x is a patch by our rule: a
  0.7.x release, with the vocabulary version bumped to match.

## Decisions for Brian

1. **Build graph mode as a second mode at all?** Recommended: yes. Alternative: stop at this note.
2. **Sign the graph's content and not its name?** Recommended: yes (the verdict names the
   graph it checked). Alternative: canonicalize with the name as a quad, which makes a renamed
   graph fail.
3. **Same signature over the same bytes in both modes, no domain-separation label?**
   Recommended: yes, so a graph receipt is checkable as a byte receipt over the canonical
   N-Quads with `shasum` and `openssl`. It is **not** interoperable with `eddsa-rdfc-2022` either
   way (Q2). Alternative: a label like the hybrid's, which keeps modes distinct and loses the
   ordinary-tools check.
4. **Never emit `ca:originalName`, and refuse datasets that carry it, until D2?** Recommended:
   yes. This is a profile that departs from the spec's encoding, so the note should say it is a
   profile and not full Context Associations conformance. Alternative: implement the spec's
   encode and decode now.
5. **Context graph named `urn:sign:context:sha256:<hex>`, from the signature node and the
   target IRI** (preimage in Q1), with the signature node keeping its `urn:sign:sha256:` name?
   Recommended: yes. One content signed under two graph names then gives two context graphs that
   each verify, not one graph with two anchors. Alternative: name the context by the signature
   node alone (the first draft), which breaks on exactly that merge.
6. **Canonicalization source: settled, `ikigai-rdf`.** The family's one RDFC-1.0, already used
   by `ikigai-credential`; the prototype calls it. Recorded here, not open.
7. **Which signature a verifier reads.** Recommended: the caller names the target with
   `graph=`; signature contexts are counted per target; exactly one about that target is
   verified, and several are refused until D1 (no `context=` argument). Without `graph=`, the
   dataset must sign one graph only. Non-signature contexts are always ignored (step 3).
   Alternative: let the caller pick one of several signatures with `context=` now, which is D1's
   work brought forward.
8. **Upstream:** nothing is posted. Whether to tell the group about the `ca.ttl` gap, once
   there is something to show, is yours.
9. **Knowledge first, log later:** agree?
10. **No blank nodes in a signed graph,** as in `ikigai-credential`? Recommended: yes; a
    producer skolemizes first. Alternative: allow them within `ikigai-rdf`'s caps, which keeps
    the open verifier exposed to canonicalization cost.
11. **Data Integrity:** `sig:` graph mode now and `eddsa-rdfc-2022` proofs through
    `ikigai-credential` only when an outside verifier needs one (D8)? Recommended: yes.
    Alternative: build graph mode as Data Integrity from the start, through `ikigai-credential`,
    which already resolves keys and `did:key`; it would still need the graph as JSON-LD, a
    general endpoint for graphs that are not credentials, and it would be Ed25519 only (Q2,
    option B).
