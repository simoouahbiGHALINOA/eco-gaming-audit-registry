use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HASH_DOMAIN: &[u8] = b"eco-gaming-audit-registry:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModerationDecision {
    Warned,
    Muted,
    Suspended,
    Banned,
    Reinstated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionChange {
    Created,
    PlayerJoined,
    PlayerLeft,
    SettingsChanged,
    Ended,
    AccessRevoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEvent {
    Moderation {
        target_id: String,
        decision: ModerationDecision,
        reason: String,
    },
    AdminChange {
        setting: String,
        old_value: Option<String>,
        new_value: String,
    },
    SessionChange {
        session_id: String,
        change: SessionChange,
        details: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    sequence: u64,
    timestamp: u64,
    actor_id: String,
    subject_id: String,
    event: AuditEvent,
    previous_hash: String,
    hash: String,
}

impl AuditRecord {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    pub fn event(&self) -> &AuditEvent {
        &self.event
    }

    pub fn previous_hash(&self) -> &str {
        &self.previous_hash
    }

    pub fn hash(&self) -> &str {
        &self.hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    InvalidIdentifier(&'static str),
    InvalidText(&'static str),
    TimestampOutOfOrder,
    SequenceOverflow,
    Serialization(String),
    Io(String),
    InvalidLog(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(field) => write!(formatter, "invalid {field}"),
            Self::InvalidText(field) => write!(formatter, "invalid {field}"),
            Self::TimestampOutOfOrder => {
                formatter.write_str("timestamp must not precede the previous record")
            }
            Self::SequenceOverflow => formatter.write_str("audit sequence overflow"),
            Self::Serialization(message) => write!(formatter, "serialization failed: {message}"),
            Self::Io(message) => write!(formatter, "I/O failed: {message}"),
            Self::InvalidLog(message) => write!(formatter, "invalid audit log: {message}"),
        }
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Sequence { index: usize },
    PreviousHash { index: usize },
    InvalidRecord { index: usize, reason: String },
    Hash { index: usize },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sequence { index } => write!(formatter, "invalid sequence at record {index}"),
            Self::PreviousHash { index } => {
                write!(formatter, "previous hash mismatch at record {index}")
            }
            Self::InvalidRecord { index, reason } => {
                write!(formatter, "invalid record {index}: {reason}")
            }
            Self::Hash { index } => write!(formatter, "hash mismatch at record {index}"),
        }
    }
}

impl std::error::Error for VerifyError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRegistry {
    records: Vec<AuditRecord>,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn append(
        &mut self,
        timestamp: u64,
        actor_id: impl Into<String>,
        subject_id: impl Into<String>,
        event: AuditEvent,
    ) -> Result<&AuditRecord, AuditError> {
        let record = self.prepare_record(timestamp, actor_id.into(), subject_id.into(), event)?;
        self.records.push(record);
        Ok(self.records.last().expect("record was just appended"))
    }

    fn prepare_record(
        &self,
        timestamp: u64,
        actor_id: String,
        subject_id: String,
        event: AuditEvent,
    ) -> Result<AuditRecord, AuditError> {
        validate_record_fields(&actor_id, &subject_id, &event).map_err(|(field, reason)| {
            match reason {
                FieldError::Identifier => AuditError::InvalidIdentifier(field),
                FieldError::Text => AuditError::InvalidText(field),
            }
        })?;
        if self
            .records
            .last()
            .is_some_and(|previous| timestamp < previous.timestamp)
        {
            return Err(AuditError::TimestampOutOfOrder);
        }
        let sequence = u64::try_from(self.records.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_hash = self
            .records
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |record| record.hash.clone());
        let hash = calculate_hash(
            sequence,
            timestamp,
            &actor_id,
            &subject_id,
            &event,
            &previous_hash,
        )?;
        Ok(AuditRecord {
            sequence,
            timestamp,
            actor_id,
            subject_id,
            event,
            previous_hash,
            hash,
        })
    }

    pub fn verify(&self) -> Result<(), VerifyError> {
        let mut previous_hash = GENESIS_HASH.to_owned();
        let mut previous_timestamp = None;
        for (index, record) in self.records.iter().enumerate() {
            if record.sequence != (index as u64).saturating_add(1) {
                return Err(VerifyError::Sequence { index });
            }
            if record.previous_hash != previous_hash {
                return Err(VerifyError::PreviousHash { index });
            }
            if previous_timestamp.is_some_and(|timestamp| record.timestamp < timestamp) {
                return Err(VerifyError::InvalidRecord {
                    index,
                    reason: "timestamp precedes the previous record".to_owned(),
                });
            }
            if let Err((field, reason)) =
                validate_record_fields(&record.actor_id, &record.subject_id, &record.event)
            {
                return Err(VerifyError::InvalidRecord {
                    index,
                    reason: format!("{field}: {reason:?}"),
                });
            }
            let expected = calculate_hash(
                record.sequence,
                record.timestamp,
                &record.actor_id,
                &record.subject_id,
                &record.event,
                &record.previous_hash,
            )
            .map_err(|error| VerifyError::InvalidRecord {
                index,
                reason: error.to_string(),
            })?;
            if record.hash != expected {
                return Err(VerifyError::Hash { index });
            }
            previous_hash.clone_from(&record.hash);
            previous_timestamp = Some(record.timestamp);
        }
        Ok(())
    }

    pub fn export_json(&self) -> Result<String, AuditError> {
        self.verify()
            .map_err(|error| AuditError::InvalidLog(error.to_string()))?;
        serde_json::to_string_pretty(&self.records)
            .map_err(|error| AuditError::Serialization(error.to_string()))
    }
}

pub struct AuditLog {
    registry: AuditRegistry,
    file: File,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref();
        let contents = if path.exists() {
            fs::read_to_string(path).map_err(|error| AuditError::Io(error.to_string()))?
        } else {
            String::new()
        };
        let registry = parse_jsonl(&contents)?;
        registry
            .verify()
            .map_err(|error| AuditError::InvalidLog(error.to_string()))?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(path)
            .map_err(|error| AuditError::Io(error.to_string()))?;
        Ok(Self { registry, file })
    }

    pub fn registry(&self) -> &AuditRegistry {
        &self.registry
    }

    pub fn append(
        &mut self,
        timestamp: u64,
        actor_id: impl Into<String>,
        subject_id: impl Into<String>,
        event: AuditEvent,
    ) -> Result<&AuditRecord, AuditError> {
        let record =
            self.registry
                .prepare_record(timestamp, actor_id.into(), subject_id.into(), event)?;
        let mut line = serde_json::to_vec(&record)
            .map_err(|error| AuditError::Serialization(error.to_string()))?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
            .map_err(|error| AuditError::Io(error.to_string()))?;
        self.registry.records.push(record);
        Ok(self
            .registry
            .records
            .last()
            .expect("record was just appended"))
    }

    pub fn export_json(&self) -> Result<String, AuditError> {
        self.registry.export_json()
    }
}

fn parse_jsonl(contents: &str) -> Result<AuditRegistry, AuditError> {
    if !contents.is_empty() && !contents.ends_with('\n') {
        return Err(AuditError::InvalidLog(
            "final record is missing its line terminator".to_owned(),
        ));
    }
    let mut registry = AuditRegistry::new();
    for (index, line) in contents.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(AuditError::InvalidLog(format!(
                "blank line at line {}",
                index + 1
            )));
        }
        let record: AuditRecord = serde_json::from_str(line)
            .map_err(|error| AuditError::InvalidLog(format!("line {}: {error}", index + 1)))?;
        registry.records.push(record);
    }
    Ok(registry)
}

#[derive(Debug)]
enum FieldError {
    Identifier,
    Text,
}

fn validate_record_fields(
    actor_id: &str,
    subject_id: &str,
    event: &AuditEvent,
) -> Result<(), (&'static str, FieldError)> {
    validate_identifier(actor_id).map_err(|()| ("actor_id", FieldError::Identifier))?;
    validate_identifier(subject_id).map_err(|()| ("subject_id", FieldError::Identifier))?;
    match event {
        AuditEvent::Moderation {
            target_id, reason, ..
        } => {
            validate_identifier(target_id).map_err(|()| ("target_id", FieldError::Identifier))?;
            validate_text(reason, 1024).map_err(|()| ("reason", FieldError::Text))?;
        }
        AuditEvent::AdminChange {
            setting,
            old_value,
            new_value,
        } => {
            validate_text(setting, 128).map_err(|()| ("setting", FieldError::Text))?;
            if let Some(value) = old_value {
                validate_text(value, 512).map_err(|()| ("old_value", FieldError::Text))?;
            }
            validate_text(new_value, 512).map_err(|()| ("new_value", FieldError::Text))?;
        }
        AuditEvent::SessionChange {
            session_id,
            details,
            ..
        } => {
            validate_identifier(session_id).map_err(|()| ("session_id", FieldError::Identifier))?;
            if let Some(details) = details {
                validate_text(details, 512).map_err(|()| ("details", FieldError::Text))?;
            }
        }
    }
    Ok(())
}

fn validate_identifier(value: &str) -> Result<(), ()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(());
    }
    Ok(())
}

fn validate_text(value: &str, max_length: usize) -> Result<(), ()> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > max_length
        || value.chars().any(char::is_control)
    {
        return Err(());
    }
    Ok(())
}

fn calculate_hash(
    sequence: u64,
    timestamp: u64,
    actor_id: &str,
    subject_id: &str,
    event: &AuditEvent,
    previous_hash: &str,
) -> Result<String, AuditError> {
    #[derive(Serialize)]
    struct HashInput<'a> {
        sequence: u64,
        timestamp: u64,
        actor_id: &'a str,
        subject_id: &'a str,
        event: &'a AuditEvent,
        previous_hash: &'a str,
    }

    let input = HashInput {
        sequence,
        timestamp,
        actor_id,
        subject_id,
        event,
        previous_hash,
    };
    let serialized =
        serde_json::to_vec(&input).map_err(|error| AuditError::Serialization(error.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(HASH_DOMAIN);
    hasher.update(serialized);
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moderation_event() -> AuditEvent {
        AuditEvent::Moderation {
            target_id: "player-42".into(),
            decision: ModerationDecision::Muted,
            reason: "Repeated abusive chat".into(),
        }
    }

    #[test]
    fn appends_and_verifies_a_moderation_and_admin_chain() {
        let mut registry = AuditRegistry::new();
        let first = registry
            .append(100, "moderator-7", "player-42", moderation_event())
            .expect("valid moderation event");
        assert_eq!(first.sequence(), 1);
        assert_eq!(first.previous_hash(), GENESIS_HASH);
        let first_hash = first.hash().to_owned();

        let second = registry
            .append(
                101,
                "admin-1",
                "server-3",
                AuditEvent::AdminChange {
                    setting: "ranked_queue".into(),
                    old_value: Some("enabled".into()),
                    new_value: "disabled".into(),
                },
            )
            .expect("valid admin event");
        assert_eq!(second.sequence(), 2);
        assert_eq!(second.previous_hash(), first_hash);
        registry.verify().expect("valid chain");
    }

    #[test]
    fn rejects_invalid_values_and_decreasing_timestamps() {
        let mut registry = AuditRegistry::new();
        assert_eq!(
            registry.append(1, "bad actor", "player-1", moderation_event()),
            Err(AuditError::InvalidIdentifier("actor_id"))
        );
        assert_eq!(
            registry.append(
                1,
                "mod-1",
                "player-1",
                AuditEvent::Moderation {
                    target_id: "player-1".into(),
                    decision: ModerationDecision::Muted,
                    reason: "  padded reason".into(),
                },
            ),
            Err(AuditError::InvalidText("reason"))
        );

        registry
            .append(10, "mod-1", "player-1", moderation_event())
            .expect("first event");
        assert_eq!(
            registry.append(
                9,
                "mod-1",
                "player-1",
                AuditEvent::SessionChange {
                    session_id: "session-1".into(),
                    change: SessionChange::Ended,
                    details: None,
                },
            ),
            Err(AuditError::TimestampOutOfOrder)
        );
    }

    #[test]
    fn detects_record_tampering() {
        let mut registry = AuditRegistry::new();
        registry
            .append(10, "mod-1", "player-1", moderation_event())
            .expect("valid event");
        registry.records[0].subject_id = "player-99".into();
        assert_eq!(registry.verify(), Err(VerifyError::Hash { index: 0 }));
    }

    #[test]
    fn exports_repeatably_and_persists_jsonl() {
        let path = std::env::current_dir()
            .expect("current directory")
            .join(format!("audit-registry-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);
        let expected_export = {
            let mut log = AuditLog::open(&path).expect("open empty log");
            log.append(10, "mod-1", "player-1", moderation_event())
                .expect("append record");
            log.append(
                11,
                "host-1",
                "session-1",
                AuditEvent::SessionChange {
                    session_id: "session-1".into(),
                    change: SessionChange::PlayerJoined,
                    details: Some("player-42".into()),
                },
            )
            .expect("append session event");
            log.export_json().expect("deterministic export")
        };
        let log = AuditLog::open(&path).expect("reopen log");
        assert_eq!(log.registry().records().len(), 2);
        log.registry().verify().expect("persisted chain verifies");
        assert_eq!(log.export_json().expect("reloaded export"), expected_export);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_a_truncated_jsonl_tail_before_appending() {
        let path = std::env::current_dir()
            .expect("current directory")
            .join(format!(
                "audit-registry-truncated-test-{}.jsonl",
                std::process::id()
            ));
        fs::write(&path, b"{\"incomplete\":true}").expect("write truncated record");
        assert!(matches!(
            AuditLog::open(&path),
            Err(AuditError::InvalidLog(message)) if message.contains("line terminator")
        ));
        let _ = fs::remove_file(path);
    }
}
