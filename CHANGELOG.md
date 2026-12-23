# Changelog

## Unreleased

### Added

- Design note `docs/design/context-associations.md` and a test-only prototype
  (`tests/context_association_spike.rs`) for signing a graph inside one TriG dataset with RDF
  Context Associations, canonicalizing through `ikigai-rdf`. No change to the library or its endpoints (ledger #5028).

### Changed

- Minimum Rust version is now 1.89 (keccak 0.2.3 requires it).

### Fixed

- Builds for wasm32 again on a fresh dependency resolve.
