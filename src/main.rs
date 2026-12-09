use eco_gaming_audit_registry::{AuditEvent, AuditRegistry, ModerationDecision, SessionChange};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut registry = AuditRegistry::new();
    registry.append(
        1_735_689_600_000,
        "moderator-7",
        "player-42",
        AuditEvent::Moderation {
            target_id: "player-42".into(),
            decision: ModerationDecision::Warned,
            reason: "Demonstration audit entry".into(),
        },
    )?;
    registry.append(
        1_735_689_601_000,
        "host-2",
        "session-19",
        AuditEvent::SessionChange {
            session_id: "session-19".into(),
            change: SessionChange::Created,
            details: None,
        },
    )?;
    registry.verify()?;
    println!("{}", registry.export_json()?);
    Ok(())
}
