# Architecture

The crate is a small, storage-agnostic audit core for game moderation, admin
configuration changes, and session lifecycle events.

## Data flow

1. Callers construct a typed `AuditEvent` and supply actor/subject identifiers
   and a UTC Unix-millisecond timestamp.
2. `AuditRegistry::append` validates bounded identifiers and text, enforces
   nondecreasing timestamps, assigns the next sequence, and computes a record
   digest.
3. Each digest hashes a versioned domain prefix and the deterministic JSON
   encoding of the record's sequence, timestamp, actor, subject, event, and
   previous digest. The first record references a 32-byte zero genesis value.
4. `AuditRegistry::verify` validates every record and recomputes the complete
   chain. `export_json` verifies first, then serializes records in insertion
   order with stable struct-field order.
5. `AuditLog` loads and verifies JSON Lines records on open. Its append path
   writes one complete JSON object and newline, syncs the file, and only then
   advances its in-memory registry.

## Record categories

- **Moderation:** target player, typed decision (warn, mute, suspend, ban,
  reinstate), and a required reason.
- **Admin change:** setting name, optional previous value, and required new
  value.
- **Session change:** session identifier, typed lifecycle/access change, and
  optional details.

## Guarantees and limits

Records are private-field values exposed through read-only accessors. The
supported API only appends, and loading rejects malformed, invalid, or
chain-inconsistent files. The digest chain detects accidental or partial
tampering; it does not prevent an authorized filesystem actor from replacing
the entire file and recomputing every hash. Use access controls, backups, and
externally retained checkpoints where stronger evidence is required.

The JSON Lines persistence adapter is intentionally single-writer. Applications
that write concurrently must serialize writers or provide an external lock.
The library does not choose a clock, authorize actors, or impose a retention
policy; callers supply timestamps and enforce identity/permissions.
