# ikigai-sign

**Signing and verification** for [ikigai](https://github.com/ikigai-rs) — a
substrate primitive, not a one-off. Sign any representation, verify it later; a
signature is itself an **RDF graph**, and keys are ordinary **kernel-resolved
resources**.

Two endpoints:

| endpoint | verb | capability | in → out |
|---|---|---|---|
| `urn:sign:sign` | Source | **`urn:cap:sign`** (declared = kernel-enforced) | bytes + `key=<uri>` → an RDF signature-graph |
| `urn:sign:verify` | Source | open | bytes + `sig=<graph>` + `key=<pubkey>` → a verdict |

And, for protocols that carry the signature themselves (JWS, DPoP, HTTP Message Signatures),
three more ([below](#bare-signatures-and-jwks)):

| endpoint | verb | capability | in → out |
|---|---|---|---|
| `urn:sign:raw` | Source | **`urn:cap:sign:raw`**, and a key the host named | bytes + `key=<uri>` → the bare 64-byte signature |
| `urn:sign:jwk` | Source | open | `key=<pubkey>` → its JWK |
| `urn:sign:jwk-thumbprint` | Source | open | `key=<pubkey>` → its RFC 7638 thumbprint |

Signing is authority, so it's capability-gated; verification uses only public
keys, so it's open.

**Two algorithms, and the caller never picks one.** **Ed25519** (small, fast,
deterministic) and, since 0.2.0, **ES256** (ECDSA P-256 — what the Secure Enclave,
TPMs, and WebAuthn speak). On the sign side the algorithm is discovered from the
key; on the verify side it is read from the graph's `sig:algorithm` and dispatched
on. Both sign deterministically, so neither costs the content-addressability below.
A third algorithm is a new id plus a signer and a verifier — never a restructure.

## Keys are resources

`sign` takes `key=<uri>` and resolves it **through the kernel** — so the key can
live anywhere the kernel can reach:

```text
sign key=urn:file:my-key.pem      # a PKCS8 file today
sign key=urn:secret:signing-key   # a Keychain/HSM-backed secret tomorrow (no change)
```

The signer holds no key material of its own — key custody (and generation) belong
to [`ikigai-secret`](https://github.com/ikigai-rs/ikigai-secret). Keys are standard
**PKCS8** (private) / **SPKI** (public), PEM or DER (auto-detected), so
`openssl genpkey -algorithm ed25519` and
`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` produce usable keys
with no bespoke tooling — and which one you handed over is decided by the PKCS8
AlgorithmIdentifier, not by an argument you have to remember. A P-256 private key
is also accepted in **SEC1** (`-----BEGIN EC PRIVATE KEY-----`, PEM or DER), with or
without the `EC PARAMETERS` block in front of it, because that is what the familiar
`openssl ecparam -name prime256v1 -genkey` writes. Its curve is checked rather than
assumed: a SEC1 key or parameters block naming any other curve is refused.

Only `urn:` and `file:` key IRIs are accepted. A key is a local resource, never a
network fetch, so `key=https://…` is refused as an invalid argument before anything
is resolved.

## The signature is a graph

```turtle
@prefix sig: <https://ikigai-rs.dev/ns/sign#> .
<urn:sign:sha256:1fcc…> a sig:Signature ;
  sig:algorithm  "Ed25519" ;                # or "ES256"
  sig:signer     "<base64 public key>" ;
  sig:value      "<base64 signature>" ;
  sig:contentHash "sha256:<hex digest of the signed bytes>" .
```

**Read `sig:algorithm` before reading the other two.** `sig:signer` is in that
algorithm's own encoding — a raw 32-byte key for Ed25519, an SPKI DER document for
ES256 — and `sig:value` is 64 bytes for both (`R‖S` and fixed-width `r‖s`
respectively, never DER), so neither length tells you which you have. An ES256
`s` is always the **low-S** half (see Verify).

**The digest names its algorithm.** `sig:contentHash` is `sha256:<hex>`, not bare
hex: a signature-graph is meant to be checkable by a stranger years from now, and a
naked digest is an unrecoverable commitment to one hash function. The tag is a text
prefix, so the literal stays greppable and joins by string equality with the same
predicate written elsewhere — [`ikigai-log`](https://github.com/ikigai-rs/ikigai-log)
seals carry `sig:contentHash` too.

Verification accepts an **untagged** digest as SHA-256, so graphs signed before
0.2.0 keep verifying; a tag this crate does not implement (`blake3:…`) is **refused**
rather than assumed — otherwise the tag would be decoration.

**So does the identifier.** The node is named `urn:sign:sha256:<hex>` — the same
reasoning one level up, and it matters more there: a literal can be reinterpreted by
a later producer, but a name is quoted, stored and pointed at, so an untagged digest
inside an IRI is the more permanent commitment. Graphs minted before 0.2.1 carry the
bare `urn:sign:<hex>` and **verify unchanged**: nothing reads the subject of a
signature-graph, so this was a discontinuity in a naming scheme, not a migration.

Because it's a graph it lives in the RDF fabric — composes with content-addressed
code-graphs ([`ikigai-sexpr`](https://github.com/ikigai-rs/ikigai-sexpr)), the log,
and verifiable credentials; it's SPARQL-able; and it's **deterministic** (no
timestamp) so the signature-graph is itself content-addressable. The signature
node's IRI is a (tagged) hash **of the signature value** — skolemized, no blank
nodes. Addressing it on the signature is deliberate: verification admits exactly one
valid signature per (message, key), so exactly one node can be minted for a signed
fact. A name derived from anything weaker would let a forgery mint a name for a fact
nobody signed.

## Verify

Verification checks the signature against the **caller-provided** public key over a
recomputed content hash — the embedded `sig:signer` is informational only:

```text
valid: signed by <base64> (algorithm Ed25519)
invalid: content hash mismatch (signed sha256:…, got sha256:…)
invalid: provided public key (…) is not the graph's signer (…)
```

Tampering with the content, the signature value, or presenting the wrong key all
return a clear `invalid`; a malformed graph or unreadable key is a clean error,
never a panic.

**Exactly one valid signature per (message, key), for both algorithms.** The node
is named after its signature, so a second valid signature would be a second name
for the same signed fact. Ed25519 verifies with `verify_strict`. ECDSA is malleable:
if `(r, s)` verifies, so does `(r, n − s)`, and anyone can compute that twin without
the key. So ES256 accepts only the **low-S** form, and `sign` always emits it:

```text
invalid: high-S ES256 signature: s is in the upper half of the group order, …
```

**A signature-graph holds one signature.** Verification finds the node typed
`sig:Signature` and reads its fields from that node only. It refuses a graph with
two such nodes (two parties' graphs concatenated or unioned: verify each against its
own graph), a `sig:` field on any other subject, and a field with two different
values. Other triples, such as a title for the signed document, are left alone. The
node's *name* is still never read, so a graph verifies whatever its node is called.

### A typed verdict

Compare on the verdict, not on its text. `ikigai_sign::verify` is the same verification as
a pure function (no kernel), answering a `Verdict`:

```rust,ignore
let verdict = ikigai_sign::verify(message, signature_graph, public_key_pem)?;
if verdict.is_valid() { /* … */ }
verdict.outcome();   // Outcome::Valid or Outcome::Invalid
verdict.reason();    // Reason::Verified, ContentHashMismatch, UnsupportedContentHash,
                     // UnsupportedAlgorithm, SignerMismatch, HighS or DoesNotVerify
verdict.algorithm(); // the graph's sig:algorithm
verdict.render();    // the text/plain answer, byte for byte
```

An `Err` (`VerifyError`) is a graph or key too malformed to verify with, as on the endpoint.
On the endpoint, `format=json` answers the same verdict as one `application/json` object;
without it, or with `format=text`, the answer is the text line it always was (every case is
pinned in `tests/vector/verdicts/text.txt`, written from the code before this change):

```json
{"outcome":"invalid","reason":"signer-mismatch","algorithm":"Ed25519","signer":null,"text":"invalid: provided public key (…) is not the graph's signer (…)"}
```

`signer` is the verified key for a valid verdict and `null` otherwise. `reason` is one of
`verified`, `content-hash-mismatch`, `unsupported-content-hash`, `unsupported-algorithm`,
`signer-mismatch`, `high-s` and `does-not-verify`; more may be added, and a reader that does
not know one reads `outcome`.

### The complete-work mode

By default verification stops as soon as it knows its answer. When the graph's
`sig:signer` is not the key given, it answers before decoding `sig:value`; a value that
does not decode, or a key of another algorithm, is an error before any math. A caller who
times the answer can tell those cases apart. A trust check that answers them all with one
sentence still shows, in its time, whether a signer id it was handed is one it knows
(Decision 8 of the trust-set design, `docs/design/trust-set.md` in
`ikigai-rs/ikigai-runtime`).

`mode=complete` (and `ikigai_sign::verify_complete`) always does the signature math, then
gives the **same answer as the default**, verdict or error:

- It does not return at the signer pre-check, and it always decodes `sig:value`.
- When the key cannot be used for the graph's `sig:algorithm` (left out, of another
  algorithm, unreadable, or it did not resolve), it verifies against the **decoy** for the
  graph's own algorithm: the key at the `decoy` template followed by `ed25519`, `es256`,
  `ml-dsa-65` or `ed25519+ml-dsa-65` (`ikigai_sign::decoy_iri`). With no template it uses a
  stand-in key built into this crate.
- A value that does not decode is replaced, for the math only, by a stand-in signature of
  the algorithm's shape.

So a known signer with a wrong value, an unknown signer (no `key`, only the decoy), a key
of another algorithm and a malformed value each cost one signature verification (two for
the hybrid, one per half) on both paths; the tests count them
(`src/tests/complete.rs`). A graph whose `sig:algorithm` this module does not verify gets no
math in either mode. The default does not change.

```text
urn:sign:verify in=… sig=… mode=complete decoy=urn:iki:trust:decoy:algorithm: [key=…]
```

`decoy` is accepted only with `mode=complete`, and its IRIs follow the `key` rules (`urn:`
or `file:`). With a decoy, `key` may be left out. Then the math runs against the decoy, but
**a decoy never answers `valid`**: where its signature would verify, the answer is
`invalid: signature does not verify against the provided public key`, the sentence a failed
signature gets. A decoy should still be a public key whose private half nobody holds.

More rules of the mode:

- **An unresolvable decoy.** With `key` given, a decoy that does not resolve is not the
  answer: the key's answer stands, and the math falls back to the built-in stand-in. With
  no `key`, the decoy's resolution error is the answer, after the math against the
  stand-in.
- **An unsupported `sig:algorithm`** gets no math and no decoy, but with `key` given it still
  costs one key resolution (the key is resolved before the graph's algorithm is looked at).
- **The cache.** By default every answer is as cacheable as its key. In the mode only a
  `valid` verdict is cacheable: an `invalid` one, like every error, is computed afresh on
  each request, so a repeated request cannot skip the math and show which signers are
  known.
- **Ed25519's order checks.** `verify_strict` returns before its math when `R` is not a
  curve point or `R` or the key is of small order. The mode runs the math first and
  combines the results after, for Ed25519 and the hybrid's Ed25519 half.
- **Key parsing.** Each key is parsed once and reused. An ML-DSA-65 public key is expanded
  when it is parsed, which costs more than a verification, so the mode expands exactly
  one in every case of an ML-DSA-65 or hybrid graph (the key the math runs against, or the
  stand-in, decoded afresh) and none for Ed25519 and ES256 graphs: naming a key of another
  algorithm in an error reads its SPKI header and never expands it. The tests count both
  (`every_case_expands_the_same_number_of_ml_dsa_keys`).

What the mode does **not** even out:

- **Key resolutions.** The decoy is resolved only when the key cannot be used, so a key of
  another algorithm costs two resolutions where the other cases cost one (pinned by
  `the_decoy_is_resolved_only_when_the_key_cannot_be_used`).
- **Parsing a key of another algorithm.** It is tried by more parsers, to name it in the
  error, than a key of the graph's algorithm, and then the decoy is parsed as well. For an
  ML-DSA-65 or hybrid graph the expansion count stays one; the Ed25519 and P-256 parses
  around it differ.
- **The library's own work.** Each verification runs to its end, but the libraries
  underneath are not documented as constant-time for public inputs. Counts are asserted;
  time is not.

Measured costs, one public-key parse and one prepare-and-verify of a short message, per
algorithm (`cargo test --release --lib -- --ignored --nocapture measure_costs`, Rust 1.100.1,
an arm64 Mac, mean of 500; two runs, the higher figure given):

| Algorithm | One key parse | One verification |
| --- | --- | --- |
| Ed25519 | 6 µs | 46 µs |
| ES256 | 0.8 µs | 169 µs |
| ML-DSA-65 | 46 µs | 31 µs |
| Ed25519+ML-DSA-65 | 36 µs | 49 µs (both halves) |

So for ML-DSA-65 a parse is not a small step beside the verification: it costs more. That is
why the mode makes the number of expansions the same in every case, instead of leaving it
out of the count.

## Cacheability

A signature is exactly as cacheable as the key it was made with. Both endpoints
mark their results cacheable and declare no golden thread of their own: the key is
the only state they read, it is read through the kernel, and the kernel folds the
key resolution's expiry and threads into the result. Serve keys under a thread (an
`ikigai-fs` cacheable mount, a keystore that cuts on rotation) and signatures cache
until the key rotates; serve them uncacheable (a secret backend read on every call)
and every signature recomputes. The signer holds no key material and watches
nothing — the thread is the keystore's to name and to cut.

## Conformance

Passes [`ikigai-conformance`](https://github.com/ikigai-rs/ikigai-conformance)
(`tests/conformance.rs`, 0.14.0): every check over both keystore kinds and both
algorithms, with one opt-out: under an Ed25519 key, BODY-INPUTS is waived for `sign`,
which refuses a one-shot `in` (Ed25519 signs in two passes; see below). The ES256 walk
holds `sign` to all four input forms. Emitted `sig:` terms are checked against this
crate's vocabulary.

The `sig:` vocabulary is defined in [`src/vocabulary.ttl`](src/vocabulary.ttl),
exported as `ikigai_sign::VOCABULARY_TTL`, and published separately from
ikigai-vocab at <https://ikigai-rs.dev/ns/sign>. The public `SIG_*` term constants
let other producers reuse its IRIs. Deployment to `/ns/sign` is manual, after the
crate is published.

## Portable code, made safe

Combined with `ikigai-sexpr`, this closes the trust half of Code-on-Demand:
**encode a program as a content-addressed graph → sign that graph → ship it →
verify on receipt → run it capability-clamped.**

## Receipts: a signed PROV-O record

A **receipt** says that something was done: who acted, under which instruction, when, and
what it produced. Here it is two files. A stranger can check it without this crate,
without ikigai and without asking whoever made it.

1. **The record**: what happened, in [PROV-O](https://www.w3.org/TR/prov-o/), as Turtle.
2. **Its signature-graph**: `urn:sign:sign` over the record's exact bytes.

For example, an agent's run that produced a commit while working on one item:

```turtle
@prefix prov: <http://www.w3.org/ns/prov#> .
@prefix xsd:  <http://www.w3.org/2001/XMLSchema#> .

<urn:example:run:id:42> a prov:Activity ;
    prov:wasAssociatedWith <urn:example:agent:name:worker-1> ;
    prov:used <https://example.org/item/id/17> ;
    prov:generated <https://example.org/repo/name/demo/commit/id/3f2c9e1> ;
    prov:startedAtTime "2026-11-18T23:00:00Z"^^xsd:dateTime ;
    prov:endedAtTime "2026-11-18T23:04:12Z"^^xsd:dateTime .
```

- `prov:wasAssociatedWith` names who acted.
- `prov:used` names the instruction, here the work item.
- `prov:generated` names what the run produced.
- Every node is an IRI, so the record joins other graphs by name.

Sign it:

```text
cat record.ttl | ikigai -c 'source urn:sign:sign key=urn:file:receipt-key.pem' > record.sig.ttl
```

```turtle
@prefix sig: <https://ikigai-rs.dev/ns/sign#> .
<urn:sign:sha256:c552…> a sig:Signature ;
  sig:algorithm   "Ed25519" ;
  sig:signer      "lO8I4fKZ…" ;
  sig:value       "wpPmOjsV…" ;
  sig:contentHash "sha256:aff80d58…" .
```

**The signature is over the record's bytes, not over a canonical form of its graph.** So
keep the record file exactly as it was signed and store both files together. Reading the
record as RDF needs no signature, and checking the signature needs no RDF.

### Checking a receipt with ordinary tools

The checker needs the two files and the signer's public key, obtained from the signer by
some channel they trust. That key must never come from `sig:signer` in the graph: a forger
would put their own key there. For Ed25519, with OpenSSL 3:

```sh
# 1. The record is the one that was signed: this digest equals sig:contentHash.
shasum -a 256 record.ttl

# 2. The signer's key signed exactly those bytes.
sed -n 's/.*sig:value "\([^"]*\)".*/\1/p' record.sig.ttl | tr -d '\n' | base64 -d > record.sig.bin
openssl pkeyutl -verify -pubin -inkey signer-pub.pem -rawin -in record.ttl -sigfile record.sig.bin
# Signature Verified Successfully

# 3. Read what it says with any RDF tool, e.g. a SPARQL SELECT over record.ttl.
```

- **One changed character fails step 2.** `worker-1` edited to `worker-2` gives `Signature Verification Failure`.
- **ES256 needs one more step.** `sig:value` is fixed-width `r‖s`, so convert it to DER before OpenSSL can check it.
- **Inside ikigai**, steps 1 and 2 are one call to `urn:sign:verify`: the record as `in`, the signature-graph as `sig`, the public key as `key`.

### What a receipt does not prove

- **That the record is true.** It proves the key holder stated it. Attribution is the
  signer's claim, so it is worth only as much as the signer's honesty. Keep the signing key
  where the agent that acted cannot reach it. A key is a resource and `sign` needs
  `urn:cap:sign`, so the host can hold both and the agent neither.
- **That no receipt is missing.** One receipt says nothing about the others. For a
  sequence, write the records through [`ikigai-log`](https://github.com/ikigai-rs/ikigai-log).
  It hash-chains its entries across rotations, its segments read as PROV-O graphs, and it
  seals the chain at intervals with this crate's `sig:` terms. A removed or altered record
  then shows between two seals. The newest records can still be cut off unnoticed unless
  the latest seal is published or held by a witness outside the writer's reach.
- **When it was signed.** The graph has no timestamp, so that it stays content-addressable.
  The time in the record is the signer's claim too. To prove a record existed by some
  moment, publish its digest or have a timestamping service sign it.

## Using it from a host

```rust,ignore
let space = ikigai_sign::space(); // binds urn:sign:sign, verify, raw, jwk, jwk-thumbprint
// Or, naming the keys that may sign bare bytes:
let space = ikigai_sign::space_with_raw_keys(["urn:secret:dpop-key"]);
```

`space()` names itself `urn:iki:space:sign` (`ikigai_sign::SPACE_ID`): it is
configuration-free, and names no key for bare-byte signing. `space_with_raw_keys` is
anonymous, since it holds different doors; name it yourself if you want it named.

Both endpoints (and the crypto) are wasm-clean.

## Bare signatures and JWKs

JWS, DPoP (RFC 9449) and HTTP Message Signatures (RFC 9421) carry a signature themselves, so
they need the signature bytes, not a graph about them, and the public key as a JWK.

- **`urn:sign:raw`** signs `in` with `key` and answers the signature, 64 bytes,
  `application/octet-stream`: Ed25519's `R‖S`, or ES256's `r‖s` (fixed width, not DER,
  low-S, RFC 6979 deterministic). They are the same bytes as the `sig:value` that
  `urn:sign:sign` writes for the same message and key. ML-DSA-65 and hybrid keys are
  refused, because no JWS or RFC 9421 algorithm names them.
- **`urn:sign:jwk`** reads an SPKI public key and answers its JWK: `{"crv":"Ed25519",
  "kty":"OKP","x":…}` (RFC 8037) or `{"crv":"P-256","kty":"EC","x":…,"y":…}` (RFC 7518). It
  writes only the required members, in the order RFC 7638 hashes them, so no private member
  (`d`) can appear. A private key handed to it is refused, and the refusal says so.
- **`urn:sign:jwk-thumbprint`** answers the RFC 7638 SHA-256 thumbprint of that JWK in
  base64url: a DPoP `jkt`.
- `ikigai_sign::jwk::PublicJwk` does the same in Rust, without a kernel.

**Who may sign bare bytes.** A bare signature carries no purpose, so a signature made for
one protocol could be offered to another. Two gates stand in front of `urn:sign:raw`:

1. The caller holds **`urn:cap:sign:raw`**. Holding `urn:cap:sign` grants no bare
   signatures. Without the capability, the call is `Denied` before any argument or key is
   read.
2. The key is one the **host named**:
   `ikigai_sign::space_with_raw_keys(["urn:secret:dpop-key"])`. The match is on the exact
   `key=` IRI, and any other key is `Denied` before it is resolved. `space()` names none, so
   until a host names a key, nothing signs bare bytes. Name a key kept for the one protocol it
   signs for.

The tests check this against published vectors: RFC 8037 appendix A (the Ed25519 JWK, its
thumbprint and its signature), RFC 7515 appendix A.3 (the ES256 JWK and its published
signature) and the DPoP key and `jkt` of RFC 9449.

## Multibase, Multikey and did:key

`ikigai_sign::multikey` has the encodings a Data Integrity proof
([vc-data-integrity](https://www.w3.org/TR/vc-data-integrity/),
[vc-di-eddsa](https://www.w3.org/TR/vc-di-eddsa/)) and a `did:key` put around an Ed25519 key:

- `multibase_encode` / `multibase_decode`: base58-btc with the `z` prefix (the `bs58` crate);
- `multikey_encode` / `multikey_decode`: `publicKeyMultibase`, base58-btc of `0xed01` and the
  32-byte key (always `z6Mk…`);
- `did_key_encode` / `did_key_resolve`: `did:key:z6Mk…` from a key, and back to its `Multikey`
  verification method (`did:key:<mk>#<mk>`).

The signer is unchanged. A Data Integrity proof gives it 64 bytes of hash data, and the 64-byte
signature it returns is the `proofValue` once multibase-encoded. The published vectors this is
tested against are committed in [`tests/vector/`](tests/vector/) with LF line endings, so the
Python and TypeScript faces can pin the same files.

## Post-quantum: ML-DSA-65 and the Ed25519 + ML-DSA-65 hybrid

Since 0.7.1 the key may also be an **ML-DSA-65** (FIPS 204) key, or a **hybrid** key file
holding one Ed25519 and one ML-DSA-65 key. The algorithm still follows the key and is written
in `sig:algorithm`; verification reads it from there, never from a length.

| `sig:algorithm` | `sig:signer` (base64 of) | `sig:value` (base64 of) | Signed message |
|---|---|---|---|
| `ML-DSA-65` | the 1,952-byte FIPS 204 public key | the 3,309-byte FIPS 204 signature | the message (deterministic variant, empty context) |
| `Ed25519+ML-DSA-65` | the 32-byte Ed25519 key, then the 1,952-byte ML-DSA-65 key | the 64-byte Ed25519 signature, then the 3,309-byte ML-DSA-65 signature | `ikigai-sign/Ed25519+ML-DSA-65/SHA-512`, a zero byte, then the SHA-512 of the message |

- An ML-DSA-65 private key is PKCS8 in the seed form (RFC 9881), PEM or DER; the public key is
  SPKI. With OpenSSL 3.5: `openssl genpkey -algorithm ML-DSA-65 -provparam
  ml-dsa.output_formats=seed-only -out ml.pem` and `openssl pkey -in ml.pem -pubout`.
- A hybrid private key is PEM text with two `PRIVATE KEY` blocks, one Ed25519 and one
  ML-DSA-65, in either order (`cat ed.pem ml.pem`); its public key is the two `PUBLIC KEY`
  blocks the same way. The hybrid is `valid` only if **both** signatures verify, and an
  `invalid` verdict says which one failed. The label keeps either half from verifying as a
  plain signature over the message.
- Both sign and verify in one pass over the message, so a one-shot streamed body is accepted.
- The implementation is RustCrypto's pure-Rust `ml-dsa` 0.1 (not yet audited), chosen because
  this crate builds for `wasm32-unknown-unknown` and `aws-lc-rs` does not. Its output is pinned
  by known-answer tests against the LAMPS example key and FIPS 204 deterministic signing.

## 0.7.2 (2026-12-27: bare signatures and JWK export, a typed verdict, a patch)

- Adds a typed verdict (ledger #5318): `verify`, `Verdict`, `Outcome`, `Reason`,
  `VerifyError` and `MEDIA_VERDICT_JSON`, and `format=json` on `urn:sign:verify`
  ([above](#a-typed-verdict)). The text answer is unchanged by a byte.
- Adds `mode=complete` and `decoy` on `urn:sign:verify`, `verify_complete`, `decoy_iri` and
  `MODE_COMPLETE` ([above](#the-complete-work-mode)). Additive: without `mode` the endpoint
  works exactly as before.

- Adds `urn:sign:raw`, `urn:sign:jwk` and `urn:sign:jwk-thumbprint` ([above](#bare-signatures-and-jwks)),
  the capability `CAP_SIGN_RAW` (`urn:cap:sign:raw`), `RAW_SIGNATURE_LEN`,
  `space_with_raw_keys` and the `jwk` module. Additive: `urn:sign:sign` and `urn:sign:verify`
  are unchanged, and no existing caller gains a bare signature. A caller needs the new
  capability, and the host must name the key.
- `space()` binds the three new doors, so a host that walks the space (a catalog, a
  conformance run) sees five endpoints where it saw two.

## 0.7.1 (ML-DSA-65 and the hybrid)

- Adds the `ML-DSA-65` and `Ed25519+ML-DSA-65` algorithms (above) and the public constants
  `ALG_ML_DSA_65`, `ALG_ED25519_ML_DSA_65`, `HYBRID_LABEL`, `ML_DSA_65_PUBLIC_KEY_LEN` and
  `ML_DSA_65_SIGNATURE_LEN`. Additive: Ed25519 and ES256 graphs are written and verified
  exactly as before, pinned by graphs from 0.7.0 in `tests/vector/v0.7.0/`.
- A wrong-algorithm public key is now named for ML-DSA-65 and hybrid keys too. The list of
  algorithms in the unsupported-algorithm verdict and in the private-key parse error grew.

## 0.7.0 (core 0.5 cascade)

- Moved to ikigai-core 0.5.7 and ikigai-conformance 0.16.0.

## 0.6.2 (Multibase, Multikey and did:key)

- Adds `ikigai_sign::multikey` (above). Sign and verify are unchanged.

## 0.5.0 (core 0.3 public API)

- Requires `ikigai-core` 0.3.0: held content is scoped to its deliverer's capability
  (ledger #2965). Hosts must use core 0.3 types with this release.
- Uses `ikigai-conformance` 0.14.0 (dev), which delivers stored body inputs under
  the caller's capability. This module does not write to the content store directly.

## 0.4.2 (a patch: body arguments declared)

- **Every argument read as a body is declared `reads_body`** (sign `in`, `content`;
  verify `in`, `sig`, `content`). From core 0.2.5 the kernel collects an undeclared
  by-reference argument itself, so on 0.2.5+ a streamed message was held whole (and one
  past the run's byte budget refused): five body-path unit tests failed against it.
- Pins `ikigai-core` 0.2.4 (`ArgSpec::reads_body`) and `ikigai-conformance` 0.12.0 (dev:
  BODIES and BODY-INPUTS).

## 0.4.1 (a patch: streamed messages)

- **`sign` and `verify` read a streamed message** (ledger #2285). Both endpoints now
  answer `invoke_body`, the method the kernel calls: the message (`in`, or a piped
  `content`) is read as a body in any form (inline, by reference, by content id) and
  hashed as it arrives, never held whole, so a message far past the run's byte budget
  signs and verifies. The answer is byte-identical to the bytes path's (`invoke`, which
  is unchanged and still reads only inline values).
  - **Ed25519 signing reads the message twice** (without prehash, RFC 8032 hashes it for
    the nonce and again for the challenge), so it needs a body that can be read again; a
    one-shot body is refused with `InvalidArgument` naming the argument and
    `urn:stream:spill`, which makes one re-readable. Sign never spills on its own. Two
    reads that differ are a `Conflict`, never a signature.
  - **ES256 signing and all verification read it once.** A `sig:contentHash` under an
    unknown digest tag is refused before the message is opened.
  - The signature-graph `verify` parses is collected under the run's byte budget:
    `OverBudget` past it. A message stream that fails part-way ends the answer with its
    error.
  - Both actions declare their failure classes (`over-budget`, `unknown`), so
    conformance's FAILURES check compares them.
- Pins `ikigai-core` 0.2.1; enables ed25519-dalek's `hazmat` feature (its streaming
  verifier and two-pass signer: no curve arithmetic here) and names `futures-util`
  (already in the graph under core).

## 0.4.0 (a minor: core 0.2.0)

- **On `ikigai-core` 0.2.0**, the streams release (ledger #2261). Core's types are in
  this crate's API, so moving cores is a breaking change for consumers: a host must be
  on core 0.2.0 too, or it links two cores. No code change was needed (ledger #2334).
- **The `sig:` vocabulary** (`src/vocabulary.ttl`, exported as
  `ikigai_sign::VOCABULARY_TTL`) defines every term the signature-graph emits; its
  `owl:versionInfo` is the crate version (ledger #231, PR 23).
- Pins: `ikigai-core` 0.2.0, `ikigai-conformance` 0.11.0 (dev, from crates.io again
  instead of a git rev). Its DATATYPES check runs and is clean (every `sig:` literal is
  a plain string against an `xsd:string` range), and FAILURES runs with nothing to
  compare: no action states failure classes.

## 0.3.2 (2026-10-14, a patch)

- **An unparseable key IRI is a typed refusal too.** `sign` and `verify` refuse a
  `key` that is not an IRI with `InvalidArgument` naming `key`, as they already did
  for a disallowed scheme; before, it was an untyped endpoint error (ledger #1495,
  PR 19).
- **The manifest declares `rust-version = "1.87"`**, measured: the oxrdf family needs
  it, and the shared CI's MSRV job now runs at 1.87 instead of skipping (ledger #232,
  PR 18).

## 0.3.1 (2026-10-14, a patch)

- **A missing input is a typed refusal.** `sign` and `verify` refuse a call that
  leaves out `in`, `key` or `sig` (with no piped `content` standing in) with core's
  `MissingArgument` naming the declared input, and one whose input is given but is
  not an inline value (or not UTF-8, where text is needed) with `InvalidArgument`
  naming it. Before, both were an untyped endpoint error, so a caller could not tell
  its own omission from a failure of the module. A given-but-unusable `in` or `sig`
  is no longer skipped in favor of `content`.
- `ikigai-conformance` 0.8.0 (dev), whose REQUIRED check found the above.
- Tests that kill the 14 survivors of a cargo-mutants run (ledger #1444); no library
  change.

**Why a patch.** No API changes. The kind of each refusal was already on the wire;
the untyped answer was the defect. A call that gave a non-inline or non-UTF-8 `in`
or `sig` beside a usable piped `content` used to be answered from `content` and is
now refused, which only a malformed call can notice.

## 0.3.0 (2026-10-09)

- **The space has a name.** `space()` is configuration-free, so it names itself
  `urn:iki:space:sign`, exported as `ikigai_sign::SPACE_ID` (ledger #987). The name
  is a cache claim: any space named that holds the same two doors. Binding another
  door onto it drops the name (core 0.1.89), so a host that extends the space names
  the result itself.
- Pins: `ikigai-core` 0.1.89, `ikigai-conformance` 0.6.0 (dev).

**Why a minor.** No API was removed, but naming changes what every host sees:
`answered-by`, `urn:kernel:topology`, the space diagrams and cache partitioning all
now carry `urn:iki:space:sign` where they showed an anonymous node. A host takes
that on deliberately, by moving its pin from `0.2` to `0.3`.

## 0.2.3 (2026-10-07, a patch)

Fixes for audit round 3 (ledger #857), each pinned by `tests/audit_857.rs`:

- **ES256 is no longer malleable.** `verify` refuses a high-S signature, the
  key-less `(r, n − s)` twin of a valid one, which minted a second
  content-addressed node for the same (message, key). `sign` emits low-S. For about
  half of all (message, key) pairs this changes the ES256 bytes `sign` produces, and
  so the node's name. It is still deterministic.
- **One signature per graph.** The graph is read per subject: exactly one
  `sig:Signature` node, fields from that node only. Before, the fields were read from
  any subject, and a graph holding two signatures gave a verdict that depended on
  triple order.
- **SEC1 P-256 keys load**, the `openssl ecparam -genkey` output the docs have
  always named, with the curve checked.
- **`key=` takes `urn:` and `file:` only**, as documented since 0.1.0 and never
  checked until now. Anything else is a typed `InvalidArgument` on `key`.

**Why a patch and not 0.3.0.** No API changes. The verdicts that change are for
inputs this crate's own documentation already called invalid: one signature per
(message, key), "the single `sig:Signature`", and only `urn:`/`file:` keys. A
search of every persisted store we hold found **no ES256 signature-graph**, so
nothing already signed stops verifying. Three consumers pin `0.2`. A 0.3.0 would cap
each of them below this security fix until someone edits its manifest; a patch
reaches them on their next resolve.

## Accessibility

Everything this crate emits is text (the verify verdict, the signature-graph, the JWK, the
thumbprint and the refusals) except the bare signature, which is 64 bytes of binary.
[ACCESSIBILITY.md](ACCESSIBILITY.md) says what that text is, the rules it follows, what is not
tested, and how to report a barrier.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
