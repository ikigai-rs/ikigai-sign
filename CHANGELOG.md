# Changelog

## Unreleased

## 0.7.2 (2026-12-27)

### Added

- `urn:sign:raw`: signs bytes and answers the bare 64-byte signature (Ed25519 `R‖S`, ES256
  `r‖s` low-S), the form JWS and RFC 9421 carry. It requires the new capability
  `urn:cap:sign:raw` (`CAP_SIGN_RAW`; `urn:cap:sign` does not grant it), and it signs only
  with keys the host names through `space_with_raw_keys`. `space()` names none (ledger #4248).
- `urn:sign:jwk` and `urn:sign:jwk-thumbprint` (open): an SPKI public key as a JWK (`OKP`
  Ed25519 per RFC 8037, `EC` P-256 per RFC 7518) and its RFC 7638 SHA-256 thumbprint. The
  `jwk` module (`PublicJwk`) does the same without a kernel. No private member can appear.
- `RAW_SIGNATURE_LEN`, and tests against RFC 8037 appendix A, RFC 7515 appendix A.3 and RFC 9449.
- A typed verdict for `urn:sign:verify` (ledger #5318): the pure function `verify` answers a
  `Verdict` with its `Outcome`, `Reason` and `sig:algorithm` (`VerifyError` when the graph or
  key cannot be used), and `format=json` answers it as one `application/json` object
  (`MEDIA_VERDICT_JSON`). The text answer is unchanged by a byte, pinned for 63 cases in
  `tests/vector/verdicts/text.txt`.
- `mode=complete` on `urn:sign:verify`, with an optional `decoy` key IRI template, and
  `verify_complete`, `decoy_iri` and `MODE_COMPLETE`: verification that always does the
  signature math (no return at the signer pre-check, `sig:value` always decoded, the decoy
  or a built-in stand-in key when the key cannot be used) and then gives the default's
  answer. The default is unchanged (ledger #5318; Decision 8 (c) of the trust-set design).
  In the mode, with no `key`, a decoy never answers `valid` (its math still runs); only a
  `valid` verdict is cacheable; Ed25519's math runs even when `R` or the key fails the order
  checks (also the hybrid's Ed25519 half); and each key is parsed once, with exactly one
  ML-DSA-65 key expansion in every case of an ML-DSA-65 or hybrid graph.

### Changed

- Naming an ML-DSA-65 public key in a wrong-algorithm error, and reading a hybrid key file,
  no longer expand an ML-DSA-65 key that is not used: the same keys are accepted and the same
  messages given, with less work.

- `urn:sign:verify` declares three more optional inputs (`format`, `mode`, `decoy`) and a
  second output, `application/json`.
- Minimum Rust version is now 1.89 (keccak 0.2.3 requires it).

### Fixed

- Builds for wasm32 again on a fresh dependency resolve.
