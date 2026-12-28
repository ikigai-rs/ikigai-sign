# Accessibility

What `ikigai-sign` emits that people read, the rules that output follows, how it is tested, and
how to report a barrier. It is not a conformance claim. Adapted from the
[ACCESSIBILITY.md template](https://github.com/mgifford/ACCESSIBILITY.md) (MIT).

| Field | Value |
|---|---|
| Target | WCAG 2.2 Level AA, for any page that presents this output; this repository writes text only (no HTML, SVG or color) |
| Status | Evaluation in progress. No conformance claim. |
| Owner | the maintainers of this repository |
| Report a barrier | [a GitHub issue](https://github.com/ikigai-rs/ikigai-sign/issues/new?labels=accessibility) with the `accessibility` label; anything security-sensitive through [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-sign/security/advisories/new) |
| Last reviewed | 2026-12-27 |

## What it emits that people read

This is a library: five endpoints a host binds. Everything it emits is text except the bare
signature from `urn:sign:raw`, which is 64 bytes of binary. The text comes from `src/lib.rs`,
`src/verdict.rs`, `src/raw.rs` and `src/jwk.rs` and, for the encoding refusals,
`src/multikey.rs`.

- **The verdict** from `urn:sign:verify`, as `text/plain` (`Verdict::render`): one line,
  `valid: signed by <base64 public key> (algorithm Ed25519)` or `invalid: <reason>`, where the
  reason is a sentence such as `content hash mismatch (signed sha256:…, got sha256:…)`,
  `provided public key (…) is not the graph's signer (…)` or the high-S refusal. Unchanged
  by ledger #5318, byte for byte: `tests/vector/verdicts/text.txt` pins the text answer for
  63 cases, written from the code before that change. `mode=complete` gives the same text.
  With `mode=complete` and no `key`, a decoy that verifies answers the failed-signature line,
  `invalid: signature does not verify against the provided public key`, never `valid:`.
- **The verdict as JSON** (ledger #5318), with `format=json`: one line of JSON,
  `{"outcome":"invalid","reason":"signer-mismatch","algorithm":"Ed25519","signer":null,"text":"invalid: …"}`.
  It is meant for programs; its `text` member is the text line above, so a host that shows
  the JSON to a person can show `text`. `reason` is a hyphenated name (`does-not-verify`),
  not a sentence.
- **The signature-graph** from `urn:sign:sign`, as `text/turtle` (`render_graph`): five
  triples about one `sig:Signature` node. It is meant for machines, but people read it too.
- **Refusals and errors**: a missing input is core's `MissingArgument` naming the input (`in`,
  `key`, `sig`); an unusable one is `InvalidArgument` naming it with a sentence (a bad key IRI, a
  key scheme other than `urn:` or `file:`, a one-shot body under an Ed25519 key, which names
  `urn:stream:spill` as the fix); a missing capability is `Denied`, naming `urn:cap:sign`; a key
  or graph that does not parse is an error prefixed with the endpoint's IRI
  (`urn:sign:verify: not a valid SPKI Ed25519 public key (PEM): …`). A well-formed public key
  of the other algorithm is named as such: `the public key is a P-256 (ES256) key, but the
  signature-graph's sig:algorithm is Ed25519; verify with the signer's Ed25519 public key`.
  The same sentence names ML-DSA-65 and Ed25519 + ML-DSA-65 hybrid keys (since 0.7.1). An
  `invalid` hybrid verdict says which half failed: `signature does not verify against the
  provided public key (the ML-DSA-65 signature fails)`.
  Since ledger #5318 `urn:sign:verify` also refuses its three optional arguments by name, each
  `InvalidArgument` with a sentence saying what is accepted: `format` (`` `xml` is not a
  format; give `text` or `json` ``), `mode` (`` `fast` is not a mode; the one mode is
  `complete` ``) and `decoy` (`a decoy is used only with mode=complete`, or the key-IRI
  scheme refusal, which also names the template the IRI was made from). With
  `mode=complete` and neither `key` nor `decoy`, the refusal is `MissingArgument` naming
  `key`.

- **Bare signatures, JWKs and their refusals** (ledger #4248, `src/raw.rs` and `src/jwk.rs`).
  `urn:sign:raw` answers 64 bytes of binary (`application/octet-stream`), not text: a host
  that shows them chooses an encoding. `urn:sign:jwk` answers one line of JSON, for example
  `{"crv":"Ed25519","kty":"OKP","x":"11qY…"}`, and `urn:sign:jwk-thumbprint` answers one
  43-character base64url line. Their refusals are sentences. A caller without the capability
  gets `urn:sign:raw requires the urn:cap:sign:raw capability; urn:cap:sign alone signs only
  a signature-graph`. A key the host did not name gets `urn:sign:raw: the host has not named
  the key `…` for signing bare bytes; a host names each such key when it mounts the module
  (ikigai_sign::space_with_raw_keys)`. A private key given to a JWK door gets `not a public
  key: this is a private key; give the SPKI public key (`openssl pkey -pubout` writes it)`,
  and a post-quantum key gets `the key is an ML-DSA-65 key; bare-byte signing takes an
  Ed25519 or P-256 (ES256) key`.

- **Encoding refusals** from `ikigai_sign::multikey` (`MultikeyError`'s display): one
  sentence that starts `not ` and says what was expected, such as `not a base58-btc multibase
  value: it must start with z` or `not an Ed25519 public key: it must be 32 bytes, got 31`.

Not this repository's: how a host shows any of this (a terminal, a web page, a log). The
wording of core's `MissingArgument`, `InvalidArgument` and `Denied` displays is
`ikigai-core`'s.

## The rules that output follows

These are the output rules; the checks and their limits are recorded below:

- A verdict says its outcome as the first word, `valid:` or `invalid:`, and an `invalid` verdict
  always gives its reason in words.
- A refusal names the argument or capability it is about, and the input-related ones say what is
  accepted instead (`a key resolves only from urn: or file:`; make the body re-readable with
  `urn:stream:spill`, or sign with an ES256 key).
- The fixed verdict and refusal text uses words rather than color or layout for meaning.
  The signature-graph is UTF-8 Turtle text. This does not establish that input-derived
  or dependency-provided text is free of terminal control sequences.

## How it is tested

Every named check has a result: Pass, Fail or Blocked, with evidence, following
[the starter's results format](https://github.com/ikigai-rs/ikigai-gonk-starter/pull/91).
A Pass covers only the stated assertions, not overall accessibility or WCAG conformance.

All Pass rows below were run on 2026-11-12 with `cargo test --all-targets`, Cargo 1.99.1
and rustc 1.99.1, on main revision `9631190a0130741dfca66cab4169d4dbf9634d3b`, before
this documentation change. All 75 tests passed. CI repeats these test files through
`cargo test --workspace` in the shared Rust workflow called by `.github/workflows/ci.yml`.
These are correctness tests, not an automated accessibility checker; they do not render a
host interface, evaluate pronunciation or establish usability with assistive technology.

| Check | Result | Evidence |
|---|---|---|
| Verdict outcome in words | Pass | `src/tests.rs`: `round_trip_sign_then_verify_is_valid`, `wrong_public_key_is_invalid`, `es256_round_trip_sign_then_verify_is_valid` and `es256_tampered_content_is_invalid` assert the `valid:` or `invalid:` prefix for their fixtures. They do not exhaust all verdicts. |
| Hash-mismatch and signer-mismatch reasons | Pass | `src/tests.rs`: `tampered_content_is_invalid_by_hash_mismatch`, `signer_mismatch_reports_a_different_embedded_signer` and `verifying_with_a_key_other_than_the_graphs_signer_says_so` assert reason text and signer details; not comprehensibility by ear. |
| High-S refusal reason | Pass | `tests/audit_857.rs`: `es256_high_s_twin_is_refused_with_a_reason` asserts `invalid:` and `high-S`; not whether that terminology is understandable. |
| Missing or unusable input identified | Pass | `src/tests.rs`: `a_missing_required_input_is_a_typed_missing_argument` and `a_given_but_unusable_input_is_a_typed_invalid_argument`; `tests/audit_857.rs`: `a_key_iri_outside_urn_and_file_is_refused_before_resolution` and `an_unparseable_key_iri_is_invalid_argument_on_key`. Check typed errors naming the input, not core's displayed wording. |
| Capability denial and one-shot recovery hint | Pass | `src/tests.rs`: `sign_without_cap_is_typed_denied` checks the error type; `ed25519_refuses_a_one_shot_body_and_names_spill` checks the argument and `urn:stream:spill` hint. They do not evaluate the displayed denial or the ease of following the hint. |
| Signature-graph structure and literal escaping | Pass | `src/tests.rs`: `signature_graph_parses_as_rdf_with_expected_triples`, `turtle_string_escapes_every_reserved_character` and `turtle_string_output_round_trips_through_a_turtle_parser`. Check RDF structure and escaping for fixtures, not human navigation of Turtle. |
| Encoding refusals say what is expected | Pass | `src/multikey/tests.rs`: `every_refusal_says_what_is_expected` asserts each `MultikeyError` message starts `not ` and names the expected form; `each_malformed_value_is_refused_with_its_reason` checks which refusal each malformed value gets. Added with 0.6.2; not part of the 2026-11-12 run above. |
| Bare-signature and JWK refusals name the capability, the key or what is expected | Pass | `cargo test --all-targets` on 2026-12-27 (rustc 1.100.1 and 1.89.0, all tests passed). `tests/raw_jwk_4248.rs`: `a_caller_without_the_raw_capability_is_denied_before_any_key_is_read` (names `urn:cap:sign:raw`), `a_key_the_host_did_not_name_is_refused_before_it_is_read` (names the key and `space_with_raw_keys`), `a_private_key_is_refused_by_the_jwk_endpoints_without_echoing_it` (says `not a public key` and what to give instead); `src/tests.rs`: `raw_refuses_a_post_quantum_key_by_name`. These check the wording is present, not that it is understood. |
| Output media types | Pass | `tests/conformance.rs`: `declared_outputs_are_the_media_types_served` checks declared versus served types for all five endpoints (since ledger #4248), and both faces of `urn:sign:verify`, `text/plain` and `application/json` (since ledger #5318); not their presentation in a host. |
| Verdict text unchanged by the typed verdict and the complete mode | Pass | `cargo test --all-targets` on 2026-12-27 (rustc 1.100.1 and 1.89.0, all tests passed). `src/tests/verdict.rs`: `the_text_answer_is_pinned_for_every_case` compares both paths' answers for 63 cases with `tests/vector/verdicts/text.txt`, written from the code before ledger #5318; `src/tests/complete.rs`: `the_mode_answers_exactly_what_the_default_answers` and `through_the_kernel_the_mode_answers_what_the_default_answers`. They pin the bytes, not how the text reads. |
| JSON verdict carries the outcome, the reason and the text line | Pass | `src/tests/complete.rs`: `the_json_face_is_the_typed_verdict` and `the_typed_verdict_agrees_with_the_text_for_every_case` (parsed with `serde_json` 1). Checks the members and that `text` is the text answer, not how a host presents JSON. |
| A decoy never reads as a valid verdict | Pass | `src/tests/complete.rs`: `a_decoy_never_answers_valid` asserts, per algorithm, on both paths, that the text answer is the failed-signature line and the JSON answer has `"outcome":"invalid"` and `"reason":"does-not-verify"`. Checks the bytes, not how a person reads them. |
| New verify arguments refused by name | Pass | `src/tests/complete.rs`: `the_new_arguments_are_refused_by_name` asserts the typed error names `format`, `mode`, `decoy` or `key`, and that the decoy refusals mention `mode=complete` or the scheme. Not whether the sentences are understood. |
| Complete output review for color, control sequences and markup | Blocked | Historical source review recorded 2026-10-31 was not a test and is not repeated by CI. No comprehensive output audit, including input-derived and dependency-provided text, was run for this update. |
| Browser presentation and manual keyboard | Blocked | No host browser or terminal interface was exercised and no person performed a keyboard pass in this update. The library supplies no interactive interface to test on its own. |
| Automated accessibility checker | Blocked | No axe or other accessibility checker was run; no host rendering or checker is configured in this repository. Rust correctness tests do not replace this check. |
| Screen reader | Blocked | No screen reader session was available or used on this output. |
| Screen magnifier | Blocked | No magnifier session was available or used on this output. |
| Speech input | Blocked | No speech-input session was available or used on this output. |
| Switch access | Blocked | No switch-access session was available or used on this output. |
| Braille display | Blocked | No braille display was available or used on this output. |

## Known limitations

Found by reading the source on 2026-10-31:

- **Long opaque strings in sentences.** The `valid:` line carries the whole base64 public key,
  the signer-mismatch verdict carries two, and the hash-mismatch verdict carries two 64-digit hex
  digests. These may be difficult to compare by ear; screen reader behavior has not been
  tested. There is no shorter form (a fingerprint) to compare.
- **A JWK and a thumbprint are opaque strings too.** The thumbprint is the shorter form for
  comparing keys (43 characters), but it is still base64url, read character by character.
- **Some errors carry a dependency's own wording.** Key and graph parse failures append the
  underlying library's error text (`…: {e}`), which this repository does not control and which
  may not say what to do.
- Every message is English only.

## Contributing

Read this file before changing any output listed above: the verdict, the signature-graph, or a
refusal. Keep the outcome as the verdict's first word, keep meaning in words, and name the input
a refusal is about. In the pull request's accessibility section, give every check a row in a
`Check | Result | Evidence` table: Pass, Fail or Blocked, with the test or command, tool and
version, scope and limits, or why it could not run. Keep unrun checks as Blocked, including
assistive technology nobody used. Historical runs CI does not repeat are Blocked with their
dates; do not carry them forward as Pass. Update this record when the evidence changes.

## Reporting a barrier

[Open an issue](https://github.com/ikigai-rs/ikigai-sign/issues/new?labels=accessibility) with
the `accessibility` label (the link sets it when GitHub lets you add labels; otherwise a
maintainer adds it): what you were doing, what happened, and the host and any assistive
technology you used, if you are comfortable sharing them. Anything security-sensitive goes
through [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-sign/security/advisories/new).
**We acknowledge a report within 7 days**, and promise nothing further.

## Change history

| Date | Change |
|---|---|
| 2026-10-31 | First version. |
| 2026-11-12 | Record current main test evidence and explicit blocked checks; clarify coverage limits and retain dated source-review limitations. |
| 2026-12-27 | Add the bare signature, the JWK, the thumbprint and their refusals (ledger #4248). |
| 2026-12-27 | Add the JSON verdict, the refusals of `format`, `mode` and `decoy`, and the pin of the text verdict (ledger #5318). |
| 2026-12-27 | A decoy with no `key` answers the failed-signature line, never `valid:` (ledger #5318, rework). |
