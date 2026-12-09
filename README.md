# ECO Gaming Audit Registry

An append-only Rust audit log for game moderation, administrator changes, and
session lifecycle events. Each validated record is SHA-256 linked to the prior
record, allowing the full chain to be verified and exported deterministically.

## Features

- Typed moderation decisions, admin setting changes, and session changes.
- Validated actor, subject, target, setting, reason, and details fields.
- Monotonic sequence numbers and timestamps, with a SHA-256 hash chain.
- `AuditLog` durable JSON Lines persistence that appends and syncs each record.
- Full-chain verification and stable, pretty-printed JSON export.

The chain is tamper-evident, not a signature or access-control system. Protect
the log file and retain trusted hash checkpoints outside the system if the
threat model includes an attacker able to rewrite the complete file.

## Quick start

```rust
use eco_gaming_audit_registry::{
    AuditEvent, AuditLog, ModerationDecision,
};

let mut log = AuditLog::open("game-audit.jsonl")?;
log.append(
    1_735_689_600_000, // UTC Unix time in milliseconds
    "moderator-7",
    "player-42",
    AuditEvent::Moderation {
        target_id: "player-42".into(),
        decision: ModerationDecision::Muted,
        reason: "Repeated abusive chat".into(),
    },
)?;
log.registry().verify()?;
let portable_json = log.export_json()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

`AuditRegistry` offers the same append, verify, and export behavior without file
storage. The command-line demo emits a verified deterministic JSON export:

```powershell
cargo run
```

## Validation

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

See [architecture](docs/architecture.md) and the [project documentation
site](docs/index.html).
