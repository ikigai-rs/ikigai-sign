# One signed dataset: RDF Context Associations beside byte signatures

Design spike, ledger #5028 (from the evaluation in #5025). Status: **proposal, nothing shipped.**
Written 2026-12-16. It answers five questions and ends with the decisions that are Brian's. The
only code is a test, `tests/context_association_spike.rs`, which proves the core of the design;
nothing here is published or posted upstream.

## Summary

- **Yes, one TriG dataset can carry both.** A named graph holds the signed record. A second named
  graph, the context graph, holds `<ctx> ca:aboutGraph <target>` and the `sig:` triples. The
  signature is taken over the target graph's RDFC-1.0 canonical N-Quads. The prototype signs and
  verifies that way through the **unchanged** `urn:sign:sign` and `urn:sign:verify`. Graph
  signing is "byte signing over canonical bytes, plus a container that says which graph".
- **Add it as a second mode; do not replace byte signing.** Byte signing is the only mode a
  stranger can check with `sha256sum` and `openssl`. Existing receipts keep verifying because
  their code path does not change.
- **Skolem names need no new rule in this crate.** The signature node is already a skolem IRI
  (`urn:sign:sha256:<hex>`), and the profile names the context graph by that same IRI. The
  decode query runs on Oxigraph, but not as the spec writes it (see Q3).
- **Second consumers:** `ikigai-knowledge` gains the most and cheaply. `ikigai-log` should keep
  its seals as they are, for a reason that is the log's own design.
- **Spec drift is real and verified:** `ca.ttl` 0.1.0 defines none of the spec's structural
  terms. Pin the spec by commit, and pin the IRIs we use in our own tests.

## Sources

Read on 2026-12-16. Pins are what I saw, not what is guaranteed to stay.

| Source | What I used | Pin |
|---|---|---|
| Context Associations spec, `spec.bs` in `KNowledgeOnWebScale/rdf-context-associations` | Terms, the exactly-one-anchor rule, blank-node recommendation, skolem encoding, decode and querying queries | `main` at `dc629a83ebd034ce4ddbd840ea5fda0b15346b1d`, committed 2026-05-22T09:01:21Z, the merge of PR #7 titled "V2". The file has no version or date field of its own; "v2" is that PR's name. Spec status `LD`, editor's draft `https://w3id.org/context-associations`. |
| Vocabulary file `ca.ttl` | What the published vocabulary defines | `https://w3id.org/context-associations` content-negotiates to `rdf-context-associations-vocabulary` `ca.ttl`, `owl:versionInfo "0.1.0"`, `dcterms:modified "2025-03-03"`. Repository head `fada5d2c5f1d9e7c2034fec88c6235d88325d0ce`, 2025-05-27. |
| Trust Envelope spec, `spec.bs` in `KNowledgeOnWebScale/TrustEnvelope` | Its statement about signing | Head `c3d0074c05b5f343cb71c743721c95fd3186ef18`, 2026-12-16. License CC-BY-SA-4.0 (GitHub license field; `LICENSE.TXT` present). I did not verify the "version 0.1" in the item. |
| `ikigai-sign` `README.md`, `src/lib.rs`, `src/vocabulary.ttl`, `tests/audit_857.rs` | Byte-signing behavior, the verifier's one-node rules | This branch, from `main` at `2fadb58` |
| `ikigai-log`, `ikigai-knowledge`, `ikigai-credential` READMEs | Second consumers, RDFC use | Public `main` as read through the GitHub API on 2026-12-16. I read READMEs only, not their code. |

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
  _:run <urn:example:worker> "worker-1" .
  <urn:example:item-5028> <urn:example:result> _:run .
}
<urn:sign:sha256:dfea…> {
  <urn:sign:sha256:dfea…> <https://w3id.org/context-associations#aboutGraph> <urn:example:record> ;
      a sig:Signature ;
      sig:algorithm "Ed25519" ; sig:signer "…" ; sig:value "…" ;
      sig:contentHash "sha256:bc99…" .
}
```

The context graph is named by the signature node. That is one name fewer to mint, it is already
a skolem IRI addressed on the signature value, and the spec's rule that the anchor's subject is
the graph's own name holds by construction.

### What is signed

The target graph's triples, as a default graph, canonicalized with RDFC-1.0 (SHA-256), written as
N-Quads lines and sorted by code point. Those bytes go to the existing signer as `in`. The
signature graph is exactly today's: same five triples, same algorithms, same verifier.

The target's **name is not signed** (decision 2). A graph name is a locator that moves when a
dataset is merged or renamed, which is what `ca:originalName` exists for. What is attested is
the content. The verdict should say which graph it verified, by name, so a reader is told.

### What a verifier does

1. Parse the TriG. A parse failure is a refusal that names the problem.
2. Find every named graph `C` that holds a triple `C ca:aboutGraph T` (subject equal to the
   graph's own name). An anchor in the default graph, or whose subject is not the graph's own
   name, is refused.
3. Require **exactly one** such context graph for this check, and exactly one anchor triple in
   it. (More than one signer over the same target is real; the profile verifies one context at a
   time, chosen by the caller, and decision 7 covers the rest.) Zero or several is refused with
   the count.
4. Require that `T` is an IRI and that **`T` is a graph in this dataset with at least one
   triple.** Otherwise refuse: `refused: the context graph <C> is about <T>, which is not a
   graph in this dataset`. This is what stops a dataset whose context names an absent graph from
   verifying anything, including an empty graph that would hash trivially.
5. Canonicalize `T`: RDFC-1.0, SHA-256, sorted N-Quads lines.
6. Remove the structural `ca:aboutGraph` triple from `C`. Hand what is left, plus the canonical
   bytes as `in`, plus the **caller's** key, to the existing verification. Everything it already
   refuses (two `sig:Signature` nodes, a repeated field, high-S, wrong key algorithm) it still
   refuses.
7. Report `valid:` or `invalid:` first, as now, with the graph's name in the sentence.

The key still never comes from the dataset.

### What the prototype showed

`tests/context_association_spike.rs`, all passing under `cargo test`:

| Test | Shows |
|---|---|
| `one_dataset_carries_the_graph_and_its_signature` | Sign, serialize to TriG, parse, verify: `valid:`. Every graph name is an IRI. |
| `the_signature_survives_a_reserialization_that_relabels_blank_nodes` | Renaming every blank node label in the text still verifies: RDFC-1.0 does its job, and byte signing could not do this. |
| `a_changed_triple_in_the_target_is_invalid` | `worker-1` to `worker-2` gives `invalid:` with `content hash mismatch`. |
| `a_context_naming_a_graph_that_is_not_there_is_refused` | The absent-target refusal in step 4, naming the graph. |
| `a_dataset_with_no_context_or_two_anchors_is_refused` | Zero and several anchors refused. |
| `the_decode_query_runs_on_oxigraph_without_a_union_graph` | Q3 below. |

### What the prototype does **not** show

- It is not pinned to the W3C RDFC-1.0 test vectors. `oxrdf`'s `Display` for N-Quads may escape
  some characters differently from the canonical N-Quads form RDFC specifies; the test fixture
  has a newline in a literal, which passes, but that is one case. A build item (B2) is a
  canonical N-Quads writer checked against the published `rdf-canon` tests.
- RDFC-1.0 is worst-case exponential in blank nodes ("dataset poisoning"). `urn:sign:verify` is
  open, so a graph-mode verifier needs a blank-node cap (B3) before it is exposed.
- `oxrdf` documents that its RDFC-1.0 does not cover RDF 1.2 triple terms. The profile refuses
  them (B2).
- I did not build for wasm32 with `rdfc-10`; it is a dev-dependency here. B1 checks it.

## Q2. Coexistence

**Keep both.** Byte mode stays the default and the interoperable one: its README procedure
checks a receipt with `shasum` and `openssl` and no RDF at all. Graph mode is for records that
are graphs and will be merged, re-serialized and queried, where bytes are the wrong thing to
sign (the prototype's relabeling test is the whole argument). Replacing byte mode would remove
the only ordinary-tools check, and it would break the receipts people already hold.

Properties of the second mode that keep it cheap and safe:

- **One cryptographic path.** Graph mode calls the same signer and verifier on canonical bytes.
  No new algorithm, no change to Ed25519, ES256 or ML-DSA behavior.
- **The mode is visible in the data.** A dataset has an anchor; a byte receipt does not. I
  recommend also a `sig:canonicalization "RDFC-1.0 SHA-256"` literal on the signature node
  (B4), so a reader of the signature alone knows what its bytes were. **Unchecked:** whether the
  current verifier accepts an unknown `sig:` predicate on the node. README says other triples
  are left alone and only a second node, a stray field on another subject, or a repeated field is
  refused; B4 must test the new predicate against it rather than assume.
- **No confusion between modes.** Canonical N-Quads text signed as bytes and the same graph
  signed in graph mode produce the same signature, because the bytes are the same. They attest
  the same statements, so this is not an attack, and it lets a byte receipt over a canonical
  file be re-presented as a graph one. I recommend no domain-separation prefix for that reason
  and because `eddsa-rdfc-2022` also signs canonical bytes. This is decision 3.

## Q3. Skolem names and the decode query

**The profile.** Every graph name in an ikigai signed dataset is an IRI, never a blank node.
The spec recommends blank-node graph names to avoid unintended merges across unrelated datasets,
and lets implementations skolemize. ikigai emits no blank nodes for names, and a signature over
content that moves between stores wants a name a verifier and a human can quote. So:

- The context graph is named by the signature node: `urn:sign:sha256:<hex of sig:value>`. It is
  unique per signature by the same argument README makes for the node: exactly one valid
  signature per (message, key).
- The target keeps whatever IRI its producer gave it. A producer with only a blank-node graph
  mints a skolem IRI first (`urn:…`) and the dataset carries that.
- Blank nodes **inside** the target graph are fine and are what RDFC-1.0 handles. The profile is
  about graph names.
- The profile does not emit `ca:originalName`, because it never relabels a name (decision 4).
  A reader that receives a dataset that does carry it, from another producer, should refuse to
  verify rather than guess, until a build item says otherwise.

**Oxigraph.** Checked with `oxigraph` 0.5.14 (in-memory store) in the last test above:

| Query form | Oxigraph result |
|---|---|
| Anything naming `GRAPH <urn:x-arq:UnionGraph>`, which is how the spec's querying form writes Jena's union graph | **Returns nothing.** Oxigraph has no such graph; the IRI is just an empty named graph. |
| A pattern `?ctx ca:aboutGraph <T>` outside any `GRAPH` block | Matches only if the evaluator is told to treat the default graph as the union (`set_default_graph_as_union`); with the default setting it matches nothing. |
| Every pattern inside `GRAPH ?ctx { … }` | Works on every store and setting. Returned the five signature triples. |

So the profile's decode query is written with all patterns inside `GRAPH ?ctx`, for "everything
said about this graph", and a plain `GRAPH <T> { ?s ?p ?o }` for the graph itself. That is
portable between Oxigraph and Jena and needs no union graph. I did not run Jena. I also did not
run the spec's own decode CONSTRUCT queries (they are written for a dataset with `ca:originalName`,
which this profile does not emit).

## Q4. Second consumers

**`ikigai-knowledge` (per-source metadata): yes, and it gains the most.** Today a source is a
Turtle file about `urn:knowledge:source:name:{name}` with `dcterms:` terms, and the README says
its terms "are not settled yet" and that it allows no blank nodes, which already fits the skolem
profile. The ledger's graphs are named `urn:iki:ledger:graph:{name}`. A context graph per ingested
graph would hold the source, its authority, its lift, and, once signed, a signature. One decode
then answers "this graph and everything said about it". Gains: a citation can name the signer of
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
| `urn:sign:verify-graph` (proposed) | Source | open | TriG `in`, `key`, optional `context=<iri>` to a verdict | Proposed |
| `urn:sign:canonical` (proposed) | Source | open | TriG `in`, `graph=<iri>` to the canonical N-Quads, `text/plain` | Proposed, so a person can see exactly what was signed |
| Signature graph (`sig:`) | Vocabulary | none | five triples, plus optional `sig:canonicalization` | Exists; one term proposed |
| Context association | Data | none | `<ctx> ca:aboutGraph <target>` | Spec's term, not ours |

## Build items

| # | Item | Notes |
|---|---|---|
| B1 | Promote `oxrdf` `rdfc-10` from dev-dependency to dependency; build `wasm32-unknown-unknown` and check MSRV 1.89 | `rdfc-10` adds `sha2` and `hex`. Not checked on wasm here. |
| B2 | A canonical N-Quads writer, tested against the W3C `rdf-canon` vectors; refuse RDF 1.2 triple terms | The prototype uses `oxrdf` `Display`; not shown to equal the RDFC form for all inputs |
| B3 | A blank-node cap on the verifier, with a refusal that names the cap | RDFC-1.0 is worst-case exponential; the endpoint is open |
| B4 | `sig:canonicalization` on the signature node, tested against the existing one-node rules | Update `src/vocabulary.ttl` and its conformance test |
| B5 | `urn:sign:sign-graph`, `urn:sign:verify-graph`, `urn:sign:canonical` | Verifier steps 1 to 7 above; refusals in words that name the graph |
| B6 | An `ACCESSIBILITY.md` update for the new refusals and verdict wording | Required by that file before any such change |
| B7 | README section: when to use which mode, and what a graph receipt does not prove | Same "does not prove" list as byte mode, plus: the graph name is not signed |
| B8 | A dataset-level test: a context from another producer carrying `ca:originalName` is refused | Per the profile |

## Deferrals

| # | Deferred | Trigger | Check by |
|---|---|---|---|
| D1 | Several signers over one target in one dataset (the spec allows chaining) | A second signer actually needs it, for example co-signed records | 2027-06-16 |
| D2 | Following the spec's own encode and decode queries, with `ca:originalName` | A consumer hands us a dataset from another producer | 2027-06-16 |
| D3 | A context graph for `ikigai-log` segments | Knowledge's use is working and someone asks for seal-with-segment in one query | 2027-06-16 |
| D4 | Signing the graph's name as well as its content | A case where a renamed graph misleads a reader | 2027-06-16 |
| D5 | Re-check the spec and `ca.ttl` against the pin | The date | 2027-03-16 |
| D6 | Trust Envelope mapping (`sign:target` to `ca:aboutGraph`) | The group defines signing, or Brian asks | 2027-03-16 |
| D7 | Streaming a large graph through canonicalization | A graph too large to hold in memory | none: no evidence yet |

## Upgrade from older versions

- **Existing receipts verify unchanged.** Graph mode adds endpoints and does not touch
  `urn:sign:verify`. This branch's change to the crate is dev-dependencies and a test; the full
  suite (77 unit, 13 conformance and the rest) passes with it. Receipts signed before 0.2.0 (untagged digest) and
  before 0.2.1 (bare `urn:sign:<hex>` node name) keep verifying as README says.
- **Nothing to migrate.** A byte receipt is never rewritten into a graph one: the key signed
  those bytes, and a new signature would need the signing key.
- **Older verifier, newer dataset.** A verifier from before graph mode, given a TriG dataset as
  its `sig`, should refuse because TriG is not Turtle. This was not run; B5 adds the test (an
  old release's refusal can be checked by feeding it the dataset).
- **Older consumer, newer signature graph.** The signature graph inside a context is the same
  five triples. If B4 adds `sig:canonicalization`, an old verifier may or may not accept the
  extra triple (see Q2). That is why B4 comes with a test, and why it ships in a minor version
  with a README line, not silently.
- **Versions.** Graph mode is additive: a minor release (0.8.0 if the next one is a feature
  release), with the vocabulary version bumped to match.

## Decisions for Brian

1. **Build graph mode as a second mode at all?** Recommended: yes. Alternative: stop at this note.
2. **Sign the graph's content and not its name?** Recommended: yes (the verdict names the
   graph it checked). Alternative: canonicalize with the name as a quad, which makes a renamed
   graph fail.
3. **Same signature over the same bytes in both modes, no domain-separation label?**
   Recommended: yes, for interop with RDFC-based suites. Alternative: a label like the
   hybrid's, which keeps modes distinct but breaks that.
4. **Never emit `ca:originalName`, and refuse datasets that carry it, until D2?** Recommended:
   yes. This is a profile that departs from the spec's encoding, so the note should say it is a
   profile and not full Context Associations conformance. Alternative: implement the spec's
   encode and decode now.
5. **Context graph named by the signature node.** Recommended: yes. Alternative: a separate
   `urn:sign:ctx:…` name.
6. **Canonicalization source:** build on `oxrdf`'s `rdfc-10` (what I prototyped) or reuse what
   `ikigai-credential` already uses (its README says RDFC-1.0 comes from `ikigai-rdf`; I did not
   read its code). One implementation across the family is better if its API fits. Your call,
   or mine after reading it.
7. **Several contexts over one target:** refuse, or let the caller pick one by `context=`?
   Recommended: let the caller pick, and say which in the verdict.
8. **Upstream:** nothing is posted. Whether to tell the group about the `ca.ttl` gap, once
   there is something to show, is yours.
9. **Knowledge first, log later:** agree?
