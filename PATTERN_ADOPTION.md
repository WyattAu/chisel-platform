# Pattern adoption

chisel-platform is the platform side of Chisel Docs: identity, assets,
and a tamper-evident audit story over the kit estate, in thin wrappers
that own the nouns while the kits own the mechanisms. Declared per
references/adoption-format.md in pattern-standards.

| Pattern | Status | Evidence |
|---|---|---|
| P83 | adopted | crates/chisel-audit/src/lib.rs:138 (append-only, SHA-256-chained, queryable document audit trail with whole-chain verification) |
| P114 | adopted | crates/chisel-auth/src/lib.rs:218 (single pinned HS256 secret, so no algorithm confusion) and crates/chisel-auth/src/lib.rs:71 (role claims parse into a closed vocabulary before any capability check) |
| T1 | adopted | crates/chisel-kernel/src/lib.rs:32 (validated_id newtypes validate on construction; callers never re-validate raw strings) |
| T28 | partial | crates/chisel-assets/src/lib.rs:69 (BLAKE3 content addresses with verify-on-read at crates/chisel-assets/src/lib.rs:115 and dedup by construction; the store is a flat revision store, no Merkle DAG links) |
