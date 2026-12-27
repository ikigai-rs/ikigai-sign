# Changelog

## Unreleased

### Added

- `urn:sign:raw`: signs bytes and answers the bare 64-byte signature (Ed25519 `R‖S`, ES256
  `r‖s` low-S), the form JWS and RFC 9421 carry. It requires the new capability
  `urn:cap:sign:raw` (`CAP_SIGN_RAW`; `urn:cap:sign` does not grant it), and it signs only
  with keys the host names through `space_with_raw_keys`. `space()` names none (ledger #4248).
- `urn:sign:jwk` and `urn:sign:jwk-thumbprint` (open): an SPKI public key as a JWK (`OKP`
  Ed25519 per RFC 8037, `EC` P-256 per RFC 7518) and its RFC 7638 SHA-256 thumbprint. The
  `jwk` module (`PublicJwk`) does the same without a kernel. No private member can appear.
- `RAW_SIGNATURE_LEN`, and tests against RFC 8037 appendix A, RFC 7515 appendix A.3 and RFC 9449.

### Changed

- Minimum Rust version is now 1.89 (keccak 0.2.3 requires it).

### Fixed

- Builds for wasm32 again on a fresh dependency resolve.
