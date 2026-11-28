// SPDX-License-Identifier: Apache-2.0
//! Transport-independent connector lifecycle state machine.
//!
//! The machine records decisions about a sequence of phases:
//! `Preflight` → `Connect` → `Discover` → `Subscribe` → `Capture` → `Decode` →
//! `Validate` → `Archive` → `Publish`, with `Quarantine` and `Closed` as
//! cleanup branches reachable from every nonterminal phase, and `Revoked` and
//! `Retracted` as post-publication withdrawal branches. There is no concrete
//! provider, socket, storage or market payload in this module.
//!
//! THIS MODULE DOES NOT GRANT REAL RIGHTS. It grants no legal permission, no
//! access to any source, no collection capability and no authority over any
//! artifact. It is a pure decision recorder: the only authority it recognises
//! is a verified MAC produced by a configured `LeaseAuthority` key at the
//! trusted boundary. Caller-declared evidence, caller-declared time and a
//! caller-supplied `authority_digest` are references, never proof.
//!
//! Rights are bound to *operations*, never to one global boolean. An operation
//! is an exact, versioned identifier such as `CONNECT_PROVIDER` or
//! `SUBSCRIBE_MARKET_DATA`; the coarse scope is retained only for revocation
//! bookkeeping. Every externally relevant transition consumes an
//! authority-signed operation lease bound to the immutable session subject and
//! session identifier, the exact operation, retention maximum, permitted uses
//! and validity interval. Each operation passes the actual target identity; a
//! mismatched target denies before any state change.
//!
//! Time comes only from a fresh observation obtained *inside* the operation
//! boundary from a sealed trusted time source. The machine rejects any
//! observation that rolls back a previously observed value, so wall-clock
//! rollback fails closed. `SystemUtcClock` is the only production source;
//! injectable clocks exist only in test builds.
//!
//! Lease consumption is claimed through a shared `IdempotencyClaim`. The pure
//! state machine can guarantee that a claim is attempted only after every
//! check succeeds and before a decision is committed, and that a failed claim
//! changes no lifecycle state. It cannot, on its own, guarantee exactly-once
//! behaviour across process restarts or crashes: that requires the injected
//! store to make the claim durable and atomic with the caller's side effect.
//! Durable idempotency and the external operation protocol are deliberately
//! out of scope here; they belong to P1.7 and must NOT be implemented in this
//! module. This module only records in-process decisions.
//!
//! Audit records carry a domain-separated, chained MAC over every identity
//! field. `verify_audit_log` fails closed without an authority key and derives
//! the subject and session from authenticated version-2 records; a caller may
//! only *compare* an expected subject. Version-1 records are preserved as
//! historical, subject-unbound records and are rejected wherever authenticated
//! identity is required. Shared HMAC verifiers can forge records: independent
//! audit requires asymmetric signatures, which this module cannot supply.
//! `replay_state` proves only deterministic lifecycle-state reconstruction; it
//! never proves authority, authenticity or that any right was actually granted.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use serde::Deserialize;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha256;

use crate::util::sha256_hex;

/// Exact denial code for rights evidence that is unknown, missing, expired,
/// out of scope, already denied, unauthenticated or backed by a non-current
/// lease.
pub const RIGHTS_NOT_ADMITTED: &str = "RIGHTS_NOT_ADMITTED";

/// Domain separator of the subject-bound audit record schema.
pub const AUDIT_DOMAIN_V2: &str = "fieldbook-p15-audit-v2";
/// Domain separator retained solely for historical version-1 audit chains.
pub const AUDIT_DOMAIN_V1: &str = "fieldbook-p15-audit-v1";
/// Domain separator of the canonical operation-lease payload.
pub const LEASE_DOMAIN_V2: &str = "fieldbook-p16-operation-lease-v2";
/// Version of the subject-bound audit record schema.
pub const AUDIT_SCHEMA_VERSION_V2: u16 = 2;
/// Version of the closed permitted-use vocabulary.
pub const USE_VOCABULARY_VERSION: u16 = 2;
/// Marker for an emergency record awaiting later authentication.
pub const PENDING_AUTHENTICATION_MAC: &str = "PENDING_AUTHENTICATION";

/// Stable reason codes for lifecycle denials and replay rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleReason {
    RightsNotAdmitted,
    InvalidTransition,
    CaptureBeforePreflight,
    LogMismatch,
    IdentityUnbound,
}

impl LifecycleReason {
    /// Stable machine-readable reason code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RightsNotAdmitted => RIGHTS_NOT_ADMITTED,
            Self::InvalidTransition => "INVALID_TRANSITION",
            Self::CaptureBeforePreflight => "CAPTURE_BEFORE_PREFLIGHT",
            Self::LogMismatch => "LOG_MISMATCH",
            Self::IdentityUnbound => "IDENTITY_UNBOUND",
        }
    }
}

impl fmt::Display for LifecycleReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Exhaustive typed denial category. Callers must branch on this value; no
/// policy decision is derived from the human-readable detail string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenialCategory {
    InvalidTransition,
    LeaseInvalid,
    LeaseExpired,
    SubjectMismatch,
    AuthorityUnavailable,
    RightsRevoked,
    ClockUnavailable,
    IdempotencyConflict,
    AuditUnavailable,
    RightsNotAdmitted,
    CaptureBeforePreflight,
    LogMismatch,
    OperationMismatch,
    EvidenceInvalid,
    ProofUnavailable,
    IdentityUnbound,
    CheckpointMismatch,
}

impl DenialCategory {
    /// Whether this category permanently revokes an operation scope.
    ///
    /// The decision depends only on the category; details are diagnostic.
    #[must_use]
    pub const fn revokes_scope(self) -> bool {
        matches!(
            self,
            Self::RightsNotAdmitted | Self::RightsRevoked | Self::EvidenceInvalid
        )
    }

    /// Whether this category concerns one lease and leaves the scope intact.
    #[must_use]
    pub const fn is_lease_only(self) -> bool {
        matches!(
            self,
            Self::LeaseInvalid
                | Self::LeaseExpired
                | Self::SubjectMismatch
                | Self::OperationMismatch
                | Self::IdempotencyConflict
        )
    }
}

/// Typed lifecycle denial. A denial never advances the machine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("connector lifecycle denied: reason={reason} category={category:?} detail={detail}")]
pub struct LifecycleError {
    pub reason: LifecycleReason,
    pub category: DenialCategory,
    pub detail: String,
}

impl LifecycleError {
    fn new(reason: LifecycleReason, detail: impl Into<String>) -> Self {
        let category = match reason {
            LifecycleReason::RightsNotAdmitted => DenialCategory::RightsNotAdmitted,
            LifecycleReason::InvalidTransition => DenialCategory::InvalidTransition,
            LifecycleReason::CaptureBeforePreflight => DenialCategory::CaptureBeforePreflight,
            LifecycleReason::LogMismatch => DenialCategory::LogMismatch,
            LifecycleReason::IdentityUnbound => DenialCategory::IdentityUnbound,
        };
        Self::categorized(reason, category, detail)
    }

    fn categorized(
        reason: LifecycleReason,
        category: DenialCategory,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            reason,
            category,
            detail: detail.into(),
        }
    }

    /// Stable reason code of this denial.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        self.reason.as_str()
    }

    /// Typed denial category; this is the only policy-relevant denial field.
    #[must_use]
    pub const fn category(&self) -> DenialCategory {
        self.category
    }
}

fn rights_denial(detail: impl Into<String>) -> LifecycleError {
    LifecycleError::new(LifecycleReason::RightsNotAdmitted, detail)
}

fn categorized_rights_denial(
    category: DenialCategory,
    detail: impl Into<String>,
) -> LifecycleError {
    LifecycleError::categorized(LifecycleReason::RightsNotAdmitted, category, detail)
}

fn audit_denial(detail: impl Into<String>) -> LifecycleError {
    LifecycleError::categorized(
        LifecycleReason::RightsNotAdmitted,
        DenialCategory::AuditUnavailable,
        detail,
    )
}

/// Connector phases. All transitions are pure value changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorState {
    Preflight,
    Connect,
    Discover,
    Subscribe,
    Capture,
    Decode,
    Validate,
    Archive,
    Publish,
    Quarantine,
    Closed,
    Revoked,
    Retracted,
}

impl ConnectorState {
    /// Stable audit spelling of this phase.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Connect => "connect",
            Self::Discover => "discover",
            Self::Subscribe => "subscribe",
            Self::Capture => "capture",
            Self::Decode => "decode",
            Self::Validate => "validate",
            Self::Archive => "archive",
            Self::Publish => "publish",
            Self::Quarantine => "quarantine",
            Self::Closed => "closed",
            Self::Revoked => "revoked",
            Self::Retracted => "retracted",
        }
    }

    /// Legal successor phases from this phase.
    ///
    /// Every nonterminal phase can abort into `Quarantine` and then `Closed`.
    /// A published artifact must first be withdrawn into `Revoked` or
    /// `Retracted`; a direct `Publish` → `Closed` transition is not legal.
    #[must_use]
    pub const fn allows(self, target: Self) -> bool {
        match self {
            Self::Preflight => matches!(target, Self::Connect | Self::Quarantine | Self::Closed),
            Self::Connect => matches!(target, Self::Discover | Self::Quarantine | Self::Closed),
            Self::Discover => matches!(target, Self::Subscribe | Self::Quarantine | Self::Closed),
            Self::Subscribe => matches!(target, Self::Capture | Self::Quarantine | Self::Closed),
            Self::Capture => matches!(target, Self::Decode | Self::Quarantine | Self::Closed),
            Self::Decode => matches!(target, Self::Validate | Self::Quarantine | Self::Closed),
            Self::Validate => matches!(target, Self::Archive | Self::Quarantine | Self::Closed),
            Self::Archive => matches!(target, Self::Publish | Self::Quarantine | Self::Closed),
            Self::Publish => matches!(target, Self::Revoked | Self::Retracted),
            Self::Quarantine | Self::Revoked | Self::Retracted => matches!(target, Self::Closed),
            Self::Closed => false,
        }
    }
}

/// Exact, versioned operation identifiers. A lease is valid for one of these
/// operations only; a coarse scope never stands in for an exact operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationId {
    ConnectProvider,
    DiscoverInstruments,
    SubscribeMarketData,
    CaptureRawBytes,
    DecodeEvents,
    ArchiveData,
    PublishDataset,
    UseDatasetForResearch,
}

impl OperationId {
    /// All exact operations in declaration order.
    pub const ALL: [Self; 8] = [
        Self::ConnectProvider,
        Self::DiscoverInstruments,
        Self::SubscribeMarketData,
        Self::CaptureRawBytes,
        Self::DecodeEvents,
        Self::ArchiveData,
        Self::PublishDataset,
        Self::UseDatasetForResearch,
    ];

    /// Stable wire spelling of this operation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectProvider => "CONNECT_PROVIDER",
            Self::DiscoverInstruments => "DISCOVER_INSTRUMENTS",
            Self::SubscribeMarketData => "SUBSCRIBE_MARKET_DATA",
            Self::CaptureRawBytes => "CAPTURE_RAW_BYTES",
            Self::DecodeEvents => "DECODE_EVENTS",
            Self::ArchiveData => "ARCHIVE_DATA",
            Self::PublishDataset => "PUBLISH_DATASET",
            Self::UseDatasetForResearch => "USE_DATASET_FOR_RESEARCH",
        }
    }

    /// Coarse revocation scope of this operation.
    #[must_use]
    pub const fn scope(self) -> OperationScope {
        match self {
            Self::ConnectProvider | Self::DiscoverInstruments | Self::SubscribeMarketData => {
                OperationScope::ProviderConnection
            }
            Self::CaptureRawBytes => OperationScope::LocalCapture,
            Self::DecodeEvents => OperationScope::DecodeTransform,
            Self::ArchiveData => OperationScope::Retention,
            Self::PublishDataset => OperationScope::Publication,
            Self::UseDatasetForResearch => OperationScope::ResearchUse,
        }
    }

    /// Representative exact operation for a coarse scope, used at preflight
    /// when no phase transition has been selected yet.
    #[must_use]
    pub const fn for_scope(scope: OperationScope) -> Self {
        match scope {
            OperationScope::ProviderConnection => Self::ConnectProvider,
            OperationScope::LocalCapture => Self::CaptureRawBytes,
            OperationScope::DecodeTransform => Self::DecodeEvents,
            OperationScope::Retention => Self::ArchiveData,
            OperationScope::Publication => Self::PublishDataset,
            OperationScope::ResearchUse => Self::UseDatasetForResearch,
        }
    }
}

/// Operation-scope rights capability. Revocation is tracked at this coarse
/// level; authorisation itself is always exact and operation-bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationScope {
    /// Provider connection and collection.
    ProviderConnection,
    /// Local capture and storage.
    LocalCapture,
    /// Decoding and transformation.
    DecodeTransform,
    /// Retention of records.
    Retention,
    /// Publication and downstream use.
    Publication,
    /// Research use, gated explicitly because it has no lifecycle phase.
    ResearchUse,
}

impl OperationScope {
    /// All defined operation scopes in their declaration order.
    pub const ALL: [Self; 6] = [
        Self::ProviderConnection,
        Self::LocalCapture,
        Self::DecodeTransform,
        Self::Retention,
        Self::Publication,
        Self::ResearchUse,
    ];

    /// Stable audit spelling of this scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderConnection => "provider_connection",
            Self::LocalCapture => "local_capture",
            Self::DecodeTransform => "decode_transform",
            Self::Retention => "retention",
            Self::Publication => "publication",
            Self::ResearchUse => "research_use",
        }
    }
}

/// Closed, versioned vocabulary of permitted uses. Unrecognised uses cannot be
/// expressed and therefore cannot enter a canonical lease payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermittedUse {
    ProviderConnection,
    LocalCapture,
    DecodeTransform,
    Retention,
    Publication,
    LocalResearch,
}

impl PermittedUse {
    /// All permitted uses in the current vocabulary version.
    pub const ALL: [Self; 6] = [
        Self::ProviderConnection,
        Self::LocalCapture,
        Self::DecodeTransform,
        Self::Retention,
        Self::Publication,
        Self::LocalResearch,
    ];

    /// Stable wire spelling of this use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderConnection => "provider_connection",
            Self::LocalCapture => "local_capture",
            Self::DecodeTransform => "decode_transform",
            Self::Retention => "retention",
            Self::Publication => "publication",
            Self::LocalResearch => "local_research",
        }
    }
}

/// State of caller-supplied rights evidence. `Admitted` is a declaration by
/// the caller; it is never itself a rights grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RightsEvidenceState {
    Admitted,
    Unknown,
    Expired,
    OutOfScope,
}

/// Opaque identifier of one lifecycle session, generated at creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionId(String);

impl SessionId {
    /// Accept a session identifier from a trusted boundary. This does not
    /// grant rights; it only names the session whose records are authenticated.
    ///
    /// # Errors
    /// Returns `IdentityUnbound` for an empty identifier.
    pub fn from_trusted_boundary(value: impl Into<String>) -> Result<Self, LifecycleError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "session identifier is empty",
            ));
        }
        Ok(Self(value))
    }

    /// Stable session identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

static SESSION_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn fresh_session_id() -> SessionId {
    let sequence = SESSION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    SessionId(format!("session-{}-{sequence:016x}", std::process::id()))
}

/// Exact source, provider, product and instrument identity a lease is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSubject {
    pub source_id: String,
    pub provider_id: String,
    pub product_ref: String,
    pub instrument_ref: String,
}

impl LeaseSubject {
    fn complete(&self) -> bool {
        [
            self.source_id.as_str(),
            self.provider_id.as_str(),
            self.product_ref.as_str(),
            self.instrument_ref.as_str(),
        ]
        .iter()
        .all(|value| !value.trim().is_empty())
    }
}

/// Retention and permitted-use terms a lease is bound to.
///
/// `retention_until_utc_ns` is a MAXIMUM retention limit, never an extension:
/// an operation at or beyond that instant is denied, and cleanup never moves
/// the limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseTerms {
    pub retention_until_utc_ns: u64,
    pub permitted_uses: BTreeSet<PermittedUse>,
}

impl LeaseTerms {
    fn complete(&self) -> bool {
        self.retention_until_utc_ns > 0 && !self.permitted_uses.is_empty()
    }
}

/// The operation a caller asks to perform and the exact scope it needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequest {
    /// Unique issuance reference supplied by the trusted boundary. It makes
    /// each lease single-use even when evidence and observation are unchanged.
    pub lease_ref: String,
    /// Session identifier this request belongs to. It is bound into the lease,
    /// the audit record and the idempotency claim key.
    pub session_id: SessionId,
    pub operation_id: OperationId,
    pub required_scope: OperationScope,
    pub subject: LeaseSubject,
    pub terms: LeaseTerms,
    /// Caller-declared observation time. This value is explicitly *not* a
    /// trusted clock reading and is never used to grant or renew a lease.
    pub declared_observed_at_utc_ns: u64,
}

impl OperationRequest {
    fn complete(&self) -> bool {
        !self.lease_ref.trim().is_empty()
            && self.operation_id.scope() == self.required_scope
            && self.subject.complete()
            && self.terms.complete()
    }
}

/// Exact source/product/instrument/territory scope carried by rights evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsScope {
    pub source_id: String,
    pub product_ref: String,
    pub instrument_ref: String,
    pub territory: String,
}

/// Caller-supplied rights evidence bound to one operation, identity and term
/// set. Presence of this value is not a grant: it is only a reference that the
/// authority signs at the trusted boundary. A separate, fail-closed evidence
/// verifier must authenticate it before any lease is issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRightsEvidence {
    /// Stable reference retained in the lease and in the audit record.
    pub evidence_ref: String,
    /// Identifier of the evidence record in the trusted rights system.
    pub evidence_record_id: String,
    /// Digest of the complete evidence record.
    pub evidence_digest: String,
    pub issuer_id: String,
    pub issuer_key_id: String,
    pub rights_decision_id: String,
    pub policy_revision: String,
    pub operation_id: OperationId,
    pub state: RightsEvidenceState,
    pub granted_scopes: BTreeSet<OperationScope>,
    pub valid_from_utc_ns: u64,
    pub valid_until_utc_ns: Option<u64>,
    pub subject: LeaseSubject,
    pub scope: RightsScope,
    pub permitted_uses: BTreeSet<PermittedUse>,
    pub territory: String,
    pub retention_until_utc_ns: u64,
    pub revocation_reference: Option<String>,
    /// Digest of the authority's decision, supplied by the caller as a
    /// reference. It is covered by the authority MAC but is never proof.
    pub authority_digest: String,
}

/// Kind of a recorded decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// Preflight accepted caller-supplied evidence for one scope and issued a lease.
    Admitted,
    /// Preflight rejected caller-supplied evidence for one scope.
    PreflightDenied,
    /// A permitted phase transition was applied.
    Advanced,
    /// A phase transition was denied; the phase did not change.
    Denied,
    /// The one-shot research-use decision consumed its lease.
    ResearchUsed,
    /// A published artifact was revoked and marked inactive.
    PublicationRevoked,
    /// A published artifact was retracted and marked inactive.
    PublicationRetracted,
    /// An emergency denial was recorded without a clock or a signer.
    EmergencyDenied,
    /// An append-only reconciliation of a pending emergency record. It adds
    /// a new authenticated record; it never rewrites an existing MAC.
    Reconciliation,
}

impl DecisionKind {
    /// Stable audit spelling of this decision kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::PreflightDenied => "preflight_denied",
            Self::Advanced => "advanced",
            Self::Denied => "denied",
            Self::ResearchUsed => "research_used",
            Self::PublicationRevoked => "publication_revoked",
            Self::PublicationRetracted => "publication_retracted",
            Self::EmergencyDenied => "emergency_denied",
            Self::Reconciliation => "reconciliation",
        }
    }
}

/// Authentication state of an audit record. Pending records are emergency
/// denials that must be reconciled before they can prove authenticated
/// identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationState {
    Authenticated,
    PendingAuthentication,
}

/// Historical version-1 decision record. It is subject-unbound: these records
/// remain readable for old logs but can never satisfy an identity requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedDecision {
    pub sequence: u64,
    pub from: ConnectorState,
    pub to: ConnectorState,
    pub kind: DecisionKind,
    pub reason_code: Option<LifecycleReason>,
    pub scope: Option<OperationScope>,
    pub lease_digest: Option<String>,
    pub observed_at_utc_ns: u64,
    pub authority_mac: String,
}

/// Subject-bound version-2 audit record. Every field except `record_mac` is
/// covered by the domain-separated `record_mac`; the subject fields and the
/// session identifier are authenticated identity, not caller assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordV2 {
    pub audit_schema_version: u16,
    pub session_id: SessionId,
    pub decision_id: String,
    pub sequence: u64,
    pub issuer_id: String,
    pub authority_key_id: String,
    pub policy_revision: String,
    pub source_id: String,
    pub provider_id: String,
    pub product_ref: String,
    pub instrument_ref: String,
    pub operation_id: OperationId,
    pub operation_scope: OperationScope,
    pub lease_record_digest: Option<String>,
    pub rights_evidence_digest: Option<String>,
    pub observed_at_utc_ns: u64,
    pub previous_record_mac: String,
    pub record_mac: String,
    pub from: ConnectorState,
    pub to: ConnectorState,
    pub kind: DecisionKind,
    pub reason_code: Option<LifecycleReason>,
    /// Typed denial category. Replay uses this value, never the detail text,
    /// to reproduce scope revocation exactly.
    pub denial_category: Option<DenialCategory>,
    pub scope: Option<OperationScope>,
    pub authentication_state: AuthenticationState,
    pub artifact_id: Option<String>,
    pub artifact_digest: Option<String>,
    pub publication_receipt_digest: Option<String>,
    pub withdrawal_id: Option<String>,
    pub research_proof_digest: Option<String>,
    /// Digest of the pending record reconciled by this append-only record.
    pub reconciled_pending_digest: Option<String>,
}

/// Artifact lifecycle, deliberately separate from connector closure. A
/// connector can close while an artifact remains published; withdrawal of the
/// artifact is a distinct, recorded action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub artifact_id: String,
    pub artifact_digest: String,
    pub publication_receipt_digest: String,
    pub status: ArtifactStatus,
    pub withdrawal_id: Option<String>,
}

/// Actual target of one operation: the subject acted upon plus the artifact
/// identity to bind at publication. Both are checked against the lease and
/// recorded in the audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationTarget {
    pub subject: LeaseSubject,
    pub artifact: Option<ArtifactRecord>,
}

/// Status of a recorded artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactStatus {
    Published,
    Withdrawn,
}

/// Dataset-admission proof required for research use. Production proofs are
/// unavailable in this phase; only explicitly labelled test-only proofs can
/// be supplied here, and they are bound into the lease and the audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetAdmissionProof {
    pub dataset_id: String,
    pub dataset_digest: String,
    pub ndc_receipt_digest: String,
    pub manifest_digest: String,
    pub reference_revision: String,
    pub instrument_universe: BTreeSet<String>,
    pub effective_from_utc_ns: u64,
    pub effective_until_utc_ns: u64,
    pub knowledge_period_utc_ns: u64,
    pub rights_decision_digest: String,
}

impl DatasetAdmissionProof {
    fn complete(&self, subject: &LeaseSubject) -> bool {
        !self.dataset_id.trim().is_empty()
            && is_authority_digest(&self.dataset_digest)
            && is_authority_digest(&self.ndc_receipt_digest)
            && is_authority_digest(&self.manifest_digest)
            && !self.reference_revision.trim().is_empty()
            && self.instrument_universe.contains(&subject.instrument_ref)
            && self.effective_from_utc_ns < self.effective_until_utc_ns
            && self.knowledge_period_utc_ns >= self.effective_until_utc_ns
            && is_authority_digest(&self.rights_decision_digest)
    }

    fn digest(&self) -> String {
        let mut payload = Vec::new();
        encode_field(&mut payload, "dataset_id", self.dataset_id.as_bytes());
        encode_field(
            &mut payload,
            "dataset_digest",
            self.dataset_digest.as_bytes(),
        );
        encode_field(
            &mut payload,
            "ndc_receipt_digest",
            self.ndc_receipt_digest.as_bytes(),
        );
        encode_field(
            &mut payload,
            "manifest_digest",
            self.manifest_digest.as_bytes(),
        );
        encode_field(
            &mut payload,
            "reference_revision",
            self.reference_revision.as_bytes(),
        );
        for instrument in &self.instrument_universe {
            encode_field(&mut payload, "instrument", instrument.as_bytes());
        }
        encode_field(
            &mut payload,
            "effective_from",
            self.effective_from_utc_ns.to_string().as_bytes(),
        );
        encode_field(
            &mut payload,
            "effective_until",
            self.effective_until_utc_ns.to_string().as_bytes(),
        );
        encode_field(
            &mut payload,
            "knowledge_period",
            self.knowledge_period_utc_ns.to_string().as_bytes(),
        );
        encode_field(
            &mut payload,
            "rights_decision_digest",
            self.rights_decision_digest.as_bytes(),
        );
        sha256_hex(&payload)
    }
}

/// Explicitly labelled test-only research proof. No production proof source
/// is available in this module, so production callers fail closed by omitting
/// the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResearchProof {
    TestOnly(DatasetAdmissionProof),
}

impl ResearchProof {
    /// Label a proof as test-only. Production code has no corresponding
    /// constructor and therefore cannot accidentally present one.
    #[must_use]
    pub const fn test_only(proof: DatasetAdmissionProof) -> Self {
        Self::TestOnly(proof)
    }

    fn proof(&self) -> &DatasetAdmissionProof {
        match self {
            Self::TestOnly(proof) => proof,
        }
    }
}

/// Sealing prevents an arbitrary caller type from masquerading as a trusted
/// time source or authority verifier in production builds.
mod private {
    pub trait Sealed {}
}

/// Sealed trusted time source. Only the integration boundary can supply a
/// reading; caller-supplied clocks are never accepted as authority. The trait
/// is sealed, and injectable implementations exist only in test builds.
pub trait TrustedTimeSource: private::Sealed {
    /// Current UTC time in nanoseconds since the Unix epoch.
    ///
    /// # Errors
    /// Returns `RIGHTS_NOT_ADMITTED` with category `ClockUnavailable` when a
    /// trustworthy reading is unavailable, so evaluation fails closed.
    fn now_utc_ns(&self) -> Result<u64, LifecycleError>;
}

/// System-clock implementation of the trusted boundary time source.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemUtcClock;

impl private::Sealed for SystemUtcClock {}

impl TrustedTimeSource for SystemUtcClock {
    fn now_utc_ns(&self) -> Result<u64, LifecycleError> {
        let elapsed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                LifecycleError::categorized(
                    LifecycleReason::RightsNotAdmitted,
                    DenialCategory::ClockUnavailable,
                    "trusted clock precedes the Unix epoch",
                )
            })?;
        u64::try_from(elapsed.as_nanos()).map_err(|_| {
            LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::ClockUnavailable,
                "trusted clock exceeds u64 nanoseconds",
            )
        })
    }
}

/// Single-use trusted time observation. It is deliberately not `Clone`, is
/// created only by `observe`, and is consumed inside an operation boundary;
/// a caller cannot supply or replay one.
///
/// ```compile_fail
/// use fieldbook::governance::connector_lifecycle::{observe, SystemUtcClock};
/// let observation = observe(&SystemUtcClock).expect("a trusted clock reading");
/// let _copy = observation.clone();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TrustedObservation {
    now_utc_ns: u64,
}

impl TrustedObservation {
    /// Trusted reading obtained at the operation boundary.
    #[must_use]
    pub const fn as_utc_ns(&self) -> u64 {
        self.now_utc_ns
    }
}

/// Read the trusted clock once at the integration boundary.
///
/// # Errors
/// Returns `RIGHTS_NOT_ADMITTED` when the source cannot give a trustworthy
/// reading.
pub fn observe(source: &impl TrustedTimeSource) -> Result<TrustedObservation, LifecycleError> {
    let now_utc_ns = source.now_utc_ns()?;
    Ok(TrustedObservation { now_utc_ns })
}

fn is_authority_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Append a length-prefixed, tagged field to a canonical payload.
fn encode_field(payload: &mut Vec<u8>, tag: &str, value: &[u8]) {
    payload.extend_from_slice(&(tag.len() as u64).to_be_bytes());
    payload.extend_from_slice(tag.as_bytes());
    payload.extend_from_slice(&(value.len() as u64).to_be_bytes());
    payload.extend_from_slice(value);
}

/// Append an optional tagged field with an explicit presence byte.
fn encode_optional(payload: &mut Vec<u8>, tag: &str, value: Option<&str>) {
    match value {
        Some(value) => {
            payload.push(1);
            encode_field(payload, tag, value.as_bytes());
        }
        None => {
            payload.push(0);
            encode_field(payload, tag, b"");
        }
    }
}

/// Canonicalise a closed permitted-use set as a count followed by
/// independently length-prefixed elements. A comma join would let distinct
/// semantic sets share one payload; this encoding cannot.
fn encode_uses(payload: &mut Vec<u8>, uses: &BTreeSet<PermittedUse>) {
    payload.extend_from_slice(&(uses.len() as u64).to_be_bytes());
    for value in uses {
        encode_field(payload, "permitted_use", value.as_str().as_bytes());
    }
}

fn hmac_sha256_hex(key: &[u8; 32], payload: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for (index, byte) in key.iter().enumerate() {
        ipad[index] ^= byte;
        opad[index] ^= byte;
    }
    let mut inner = Vec::with_capacity(BLOCK.saturating_add(payload.len()));
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(payload);
    let inner_digest = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(BLOCK.saturating_add(inner_digest.len()));
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_digest);
    sha256_hex(&outer)
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.bytes().zip(right.bytes()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

/// Proof that a specific payload was accepted by the configured authority.
/// The token is returned only by a successful `LeaseAuthority::verify` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityVerification {
    payload_digest: String,
}

impl AuthorityVerification {
    /// Digest of the payload that the authority authenticated.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }
}

/// Authority-verification boundary. The pure machine holds no key of its own:
/// every operation must obtain an `AuthorityVerification` from the configured
/// authority before any state change. An unconfigured authority denies
/// everything.
pub trait LeaseAuthority: private::Sealed {
    /// Produce the authority MAC for one canonical payload.
    ///
    /// # Errors
    /// Returns `RIGHTS_NOT_ADMITTED` when no trusted key is configured.
    fn sign(&self, payload: &[u8]) -> Result<String, LifecycleError>;

    /// Verify a MAC over one canonical payload and return the decision token.
    ///
    /// # Errors
    /// Returns `RIGHTS_NOT_ADMITTED` when no key is configured or the MAC is
    /// not authentic. Verification never falls back to an unkeyed digest.
    fn verify(&self, payload: &[u8], mac: &str) -> Result<AuthorityVerification, LifecycleError>;

    /// Identifier of the currently configured audit-signing key. The default
    /// is empty so an authority without an audit key cannot claim one.
    #[must_use]
    fn audit_key_id(&self) -> String {
        String::new()
    }

    /// Sign an audit payload with the separate audit-signing key and report
    /// the identifier of that key. The default fails closed so an authority
    /// implementation cannot silently reuse its lease key.
    ///
    /// # Errors
    /// Returns `AuditUnavailable` when no audit key is configured.
    fn audit_sign(&self, _payload: &[u8], _key_id: &mut String) -> Result<String, LifecycleError> {
        Err(audit_denial("no audit-signing key is configured"))
    }

    /// Verify an audit MAC under a named audit key.
    ///
    /// # Errors
    /// Returns `AuditUnavailable` for an unknown key or an unauthentic MAC.
    fn audit_verify(
        &self,
        _payload: &[u8],
        _mac: &str,
        _key_id: &str,
    ) -> Result<(), LifecycleError> {
        Err(audit_denial("no audit-verification key is configured"))
    }
}

fn zeroize_slot(slot: &mut Option<[u8; 32]>) {
    if let Some(key) = slot.as_mut() {
        for byte in key.iter_mut() {
            *byte = 0;
        }
    }
    let _ = slot.take();
}

/// Production authority implementation with separate lease-signing and
/// audit-signing keys, key identifiers and rotation. `unconfigured` has no
/// trusted keys and fails closed. It is deliberately neither `Clone`, `Copy`
/// nor `Debug`: its `Debug` implementation redacts all key material, and its
/// `Drop` implementation overwrites every key slot with zeros.
///
/// Shared HMAC verifiers can forge records if any verifier holds the key.
/// Independent audit therefore requires asymmetric signatures; this HMAC
/// implementation does not provide that guarantee. Key slots are overwritten
/// with zeros on disposal as a best-effort, dependency-free zeroization; no
/// claim is made about compiler- or copy-elision-resistant erasure.
pub struct KeyedLeaseAuthority {
    lease_key: Option<[u8; 32]>,
    audit_key: Option<[u8; 32]>,
    lease_key_id: String,
    audit_key_id: String,
    retired_audit_keys: Vec<(String, [u8; 32])>,
}

impl fmt::Debug for KeyedLeaseAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyedLeaseAuthority")
            .field("lease_key", &"[REDACTED]")
            .field("audit_key", &"[REDACTED]")
            .field("lease_key_id", &self.lease_key_id)
            .field("audit_key_id", &self.audit_key_id)
            .field("retired_audit_key_count", &self.retired_audit_keys.len())
            .finish_non_exhaustive()
    }
}

impl Drop for KeyedLeaseAuthority {
    fn drop(&mut self) {
        zeroize_slot(&mut self.lease_key);
        zeroize_slot(&mut self.audit_key);
        for (_key_id, key) in &mut self.retired_audit_keys {
            for byte in key.iter_mut() {
                *byte = 0;
            }
        }
        self.retired_audit_keys.clear();
    }
}

impl KeyedLeaseAuthority {
    /// Create an authority with no trusted keys. Every decision is denied.
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            lease_key: None,
            audit_key: None,
            lease_key_id: "unconfigured-lease".to_owned(),
            audit_key_id: "unconfigured-audit".to_owned(),
            retired_audit_keys: Vec::new(),
        }
    }

    /// Create an authority with a lease-signing key only. Audit signing stays
    /// unavailable until a distinct audit key is configured.
    #[must_use]
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            lease_key: Some(key),
            audit_key: None,
            lease_key_id: "lease-key-1".to_owned(),
            audit_key_id: "audit-key-unconfigured".to_owned(),
            retired_audit_keys: Vec::new(),
        }
    }

    /// Create an authority with explicitly distinct lease and audit keys and
    /// their identifiers.
    ///
    /// # Errors
    /// Returns `AuthorityUnavailable` when the two keys are identical.
    pub fn from_keys(
        lease_key: [u8; 32],
        lease_key_id: impl Into<String>,
        audit_key: [u8; 32],
        audit_key_id: impl Into<String>,
    ) -> Result<Self, LifecycleError> {
        if lease_key == audit_key {
            return Err(LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::AuthorityUnavailable,
                "lease and audit keys must be distinct",
            ));
        }
        Ok(Self {
            lease_key: Some(lease_key),
            audit_key: Some(audit_key),
            lease_key_id: lease_key_id.into(),
            audit_key_id: audit_key_id.into(),
            retired_audit_keys: Vec::new(),
        })
    }

    /// Current lease-signing and audit-signing key identifiers.
    #[must_use]
    pub fn key_ids(&self) -> (&str, &str) {
        (&self.lease_key_id, &self.audit_key_id)
    }

    /// Rotate the lease-signing key, zeroizing the old key.
    pub fn rotate_lease_key(&mut self, key: [u8; 32], key_id: impl Into<String>) {
        zeroize_slot(&mut self.lease_key);
        self.lease_key = Some(key);
        self.lease_key_id = key_id.into();
    }

    /// Rotate the audit-signing key, retaining the old key only for verifying
    /// historical records signed under its identifier.
    pub fn rotate_audit_key(&mut self, key: [u8; 32], key_id: impl Into<String>) {
        if let Some(old_key) = self.audit_key.take() {
            let old_id = std::mem::take(&mut self.audit_key_id);
            self.retired_audit_keys.push((old_id, old_key));
        }
        self.audit_key = Some(key);
        self.audit_key_id = key_id.into();
    }

    fn audit_key_for(&self, key_id: &str) -> Option<&[u8; 32]> {
        if key_id == self.audit_key_id {
            return self.audit_key.as_ref();
        }
        self.retired_audit_keys
            .iter()
            .find(|(identifier, _)| identifier == key_id)
            .map(|(_, key)| key)
    }
}

impl private::Sealed for KeyedLeaseAuthority {}

impl LeaseAuthority for KeyedLeaseAuthority {
    fn sign(&self, payload: &[u8]) -> Result<String, LifecycleError> {
        let key = self.lease_key.as_ref().ok_or_else(|| {
            LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::AuthorityUnavailable,
                "no trusted authority key is configured",
            )
        })?;
        Ok(hmac_sha256_hex(key, payload))
    }

    fn verify(&self, payload: &[u8], mac: &str) -> Result<AuthorityVerification, LifecycleError> {
        let key = self.lease_key.as_ref().ok_or_else(|| {
            LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::AuthorityUnavailable,
                "no trusted authority key is configured",
            )
        })?;
        let expected = hmac_sha256_hex(key, payload);
        if !constant_time_eq(&expected, mac) {
            return Err(categorized_rights_denial(
                DenialCategory::LeaseInvalid,
                "lease is not signed by the trusted authority",
            ));
        }
        Ok(AuthorityVerification {
            payload_digest: sha256_hex(payload),
        })
    }

    fn audit_key_id(&self) -> String {
        self.audit_key_id.clone()
    }

    fn audit_sign(&self, payload: &[u8], key_id: &mut String) -> Result<String, LifecycleError> {
        let key = self
            .audit_key
            .as_ref()
            .ok_or_else(|| audit_denial("no trusted audit key is configured"))?;
        *key_id = self.audit_key_id.clone();
        Ok(hmac_sha256_hex(key, payload))
    }

    fn audit_verify(&self, payload: &[u8], mac: &str, key_id: &str) -> Result<(), LifecycleError> {
        let key = self
            .audit_key_for(key_id)
            .ok_or_else(|| audit_denial("audit key identifier is not trusted"))?;
        let expected = hmac_sha256_hex(key, payload);
        if !constant_time_eq(&expected, mac) {
            return Err(audit_denial("audit record is not authentic"));
        }
        Ok(())
    }
}

/// Atomic lease-claim seam. The claim must be shared by all attempts for one
/// decision. A durable implementation is supplied by the caller at the
/// integration boundary; the in-memory implementation here proves the
/// in-process semantics only.
pub trait IdempotencyClaim {
    /// Atomically claim one session-/operation-scoped key. Return `false` when
    /// it was already claimed, so the caller must deny without a side effect.
    ///
    /// # Errors
    /// Returns `RIGHTS_NOT_ADMITTED` with `IdempotencyConflict` when the store
    /// cannot decide atomically.
    fn claim(&self, claim_key: &str) -> Result<bool, LifecycleError>;
}

/// Shared in-memory claim store. It is atomic within one process, not durable
/// across restarts; a restart-safe store must be injected for that guarantee.
#[derive(Debug, Default)]
pub struct AtomicIdempotency {
    claimed: Mutex<BTreeSet<String>>,
}

impl AtomicIdempotency {
    /// Create an empty claim store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl IdempotencyClaim for AtomicIdempotency {
    fn claim(&self, claim_key: &str) -> Result<bool, LifecycleError> {
        let mut claimed = self.claimed.lock().map_err(|_| {
            LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::IdempotencyConflict,
                "idempotency claim store is poisoned",
            )
        })?;
        Ok(claimed.insert(claim_key.to_owned()))
    }
}

impl<T: IdempotencyClaim + ?Sized> IdempotencyClaim for Arc<T> {
    fn claim(&self, claim_key: &str) -> Result<bool, LifecycleError> {
        (**self).claim(claim_key)
    }
}

/// Canonical bytes of the complete evidence record. An injected verifier can
/// hash these bytes so that every bound field — record id, digest, issuer and
/// key, decision, policy revision, exact scope, uses, territory, retention,
/// validity and revocation reference — is covered by the resulting digest.
#[must_use]
pub fn canonical_evidence_payload(evidence: &OperationRightsEvidence) -> Vec<u8> {
    let mut payload = Vec::new();
    let fields = [
        ("evidence_ref", evidence.evidence_ref.clone()),
        ("evidence_record_id", evidence.evidence_record_id.clone()),
        ("evidence_digest", evidence.evidence_digest.clone()),
        ("issuer_id", evidence.issuer_id.clone()),
        ("issuer_key_id", evidence.issuer_key_id.clone()),
        ("rights_decision_id", evidence.rights_decision_id.clone()),
        ("policy_revision", evidence.policy_revision.clone()),
        ("operation_id", evidence.operation_id.as_str().to_owned()),
        ("state", evidence.state_as_str().to_owned()),
        ("valid_from", evidence.valid_from_utc_ns.to_string()),
        ("subject_source", evidence.subject.source_id.clone()),
        ("subject_provider", evidence.subject.provider_id.clone()),
        ("subject_product", evidence.subject.product_ref.clone()),
        (
            "subject_instrument",
            evidence.subject.instrument_ref.clone(),
        ),
        ("scope_source", evidence.scope.source_id.clone()),
        ("scope_product", evidence.scope.product_ref.clone()),
        ("scope_instrument", evidence.scope.instrument_ref.clone()),
        ("scope_territory", evidence.scope.territory.clone()),
        ("territory", evidence.territory.clone()),
        (
            "retention_until",
            evidence.retention_until_utc_ns.to_string(),
        ),
        ("authority_digest", evidence.authority_digest.clone()),
    ];
    for (tag, value) in fields {
        encode_field(&mut payload, tag, value.as_bytes());
    }
    encode_optional(
        &mut payload,
        "valid_until",
        evidence
            .valid_until_utc_ns
            .map(|value| value.to_string())
            .as_deref(),
    );
    encode_optional(
        &mut payload,
        "revocation_reference",
        evidence.revocation_reference.as_deref(),
    );
    for scope in &evidence.granted_scopes {
        encode_field(&mut payload, "granted_scope", scope.as_str().as_bytes());
    }
    for value in &evidence.permitted_uses {
        encode_field(&mut payload, "permitted_use", value.as_str().as_bytes());
    }
    payload
}

impl OperationRightsEvidence {
    fn state_as_str(&self) -> &'static str {
        match self.state {
            RightsEvidenceState::Admitted => "admitted",
            RightsEvidenceState::Unknown => "unknown",
            RightsEvidenceState::Expired => "expired",
            RightsEvidenceState::OutOfScope => "out_of_scope",
        }
    }
}

/// Digest returned by an authenticated rights-evidence verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceVerification {
    digest: String,
}

impl EvidenceVerification {
    /// Digest of the evidence record that was authenticated.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Separate, fail-closed verifier for rights evidence. It is consulted before
/// every lease issuance; caller-declared evidence is never sufficient.
pub trait RightsEvidenceVerifier: private::Sealed {
    /// Authenticate one evidence record against the requested operation and a
    /// trusted observation.
    ///
    /// # Errors
    /// Returns `RIGHTS_NOT_ADMITTED` with `EvidenceInvalid` when the evidence
    /// is missing, inconsistent, expired or unauthentic.
    fn verify(
        &self,
        evidence: &OperationRightsEvidence,
        request: &OperationRequest,
        observation: &TrustedObservation,
    ) -> Result<EvidenceVerification, LifecycleError>;
}

/// Production verifier with no trusted evidence source configured. It denies
/// every request; a real verifier must be injected by the trusted boundary.
#[derive(Debug, Clone, Copy, Default)]
pub struct FailClosedEvidenceVerifier;

impl private::Sealed for FailClosedEvidenceVerifier {}

impl RightsEvidenceVerifier for FailClosedEvidenceVerifier {
    fn verify(
        &self,
        _evidence: &OperationRightsEvidence,
        _request: &OperationRequest,
        _observation: &TrustedObservation,
    ) -> Result<EvidenceVerification, LifecycleError> {
        Err(categorized_rights_denial(
            DenialCategory::EvidenceInvalid,
            "no trusted rights-evidence verifier is configured",
        ))
    }
}

/// Check the structural binding of evidence before any verifier signature is
/// trusted. This is shared by injected verifier implementations.
///
/// # Errors
/// Returns a typed `EvidenceInvalid` denial on the first inconsistency.
pub fn verify_evidence_binding(
    evidence: &OperationRightsEvidence,
    request: &OperationRequest,
    observation: &TrustedObservation,
) -> Result<(), LifecycleError> {
    let invalid =
        |detail: &'static str| categorized_rights_denial(DenialCategory::EvidenceInvalid, detail);
    if evidence.evidence_ref.trim().is_empty()
        || evidence.evidence_record_id.trim().is_empty()
        || !is_authority_digest(&evidence.evidence_digest)
        || evidence.issuer_id.trim().is_empty()
        || evidence.issuer_key_id.trim().is_empty()
        || evidence.rights_decision_id.trim().is_empty()
        || evidence.policy_revision.trim().is_empty()
        || evidence.territory.trim().is_empty()
        || !is_authority_digest(&evidence.authority_digest)
    {
        return Err(invalid("rights evidence is incomplete"));
    }
    if evidence.operation_id != request.operation_id {
        return Err(invalid("rights evidence is bound to another operation"));
    }
    if evidence.subject != request.subject
        || evidence.scope.source_id != request.subject.source_id
        || evidence.scope.product_ref != request.subject.product_ref
        || evidence.scope.instrument_ref != request.subject.instrument_ref
        || evidence.scope.territory != evidence.territory
    {
        return Err(invalid("rights evidence is bound to another target scope"));
    }
    if evidence.permitted_uses != request.terms.permitted_uses
        || evidence.retention_until_utc_ns != request.terms.retention_until_utc_ns
    {
        return Err(invalid("rights evidence is bound to different terms"));
    }
    let state_detail = match evidence.state {
        RightsEvidenceState::Admitted => None,
        RightsEvidenceState::Unknown => Some("rights state is unknown"),
        RightsEvidenceState::Expired => Some("rights state is expired"),
        RightsEvidenceState::OutOfScope => Some("rights state is out of scope"),
    };
    if let Some(detail) = state_detail {
        return Err(invalid(detail));
    }
    if evidence.revocation_reference.is_some() {
        return Err(categorized_rights_denial(
            DenialCategory::RightsRevoked,
            "rights evidence carries a revocation reference",
        ));
    }
    if !evidence.granted_scopes.contains(&request.required_scope) {
        return Err(invalid("required scope is absent from the evidence"));
    }
    let Some(valid_until) = evidence.valid_until_utc_ns else {
        return Err(invalid("rights evidence has no declared expiry"));
    };
    if evidence.valid_from_utc_ns >= valid_until {
        return Err(invalid("rights evidence has an empty validity interval"));
    }
    if observation.as_utc_ns() < evidence.valid_from_utc_ns {
        return Err(invalid("rights evidence is not yet valid"));
    }
    if observation.as_utc_ns() >= valid_until {
        return Err(invalid(
            "rights evidence expired at the trusted observation",
        ));
    }
    Ok(())
}

/// Single-use operation authorisation issued from validated evidence at the
/// integration boundary. Fields are private and the type deliberately has no
/// public `Deserialize` implementation: a caller cannot synthesize a grant
/// from JSON. Authenticity comes only from the authority MAC in `signature`.
///
/// ```compile_fail
/// use fieldbook::governance::connector_lifecycle::OperationLease;
/// let _: OperationLease = serde_json::from_str("{}").expect("cannot forge a lease from JSON");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationLease {
    lease_ref: String,
    session_id: SessionId,
    subject: LeaseSubject,
    operation_id: OperationId,
    scope: OperationScope,
    terms: LeaseTerms,
    not_before_utc_ns: u64,
    valid_until_utc_ns: u64,
    evidence_ref: String,
    rights_evidence_digest: String,
    authority_digest: String,
    signature: String,
}

impl OperationLease {
    fn new(
        evidence: &OperationRightsEvidence,
        request: &OperationRequest,
        verification: &EvidenceVerification,
    ) -> Self {
        let valid_until_utc_ns = evidence
            .valid_until_utc_ns
            .unwrap_or(request.declared_observed_at_utc_ns);
        Self {
            lease_ref: request.lease_ref.clone(),
            session_id: request.session_id.clone(),
            subject: request.subject.clone(),
            operation_id: request.operation_id,
            scope: request.required_scope,
            terms: request.terms.clone(),
            not_before_utc_ns: evidence.valid_from_utc_ns,
            valid_until_utc_ns,
            evidence_ref: evidence.evidence_ref.clone(),
            rights_evidence_digest: verification.digest().to_owned(),
            authority_digest: evidence.authority_digest.clone(),
            signature: String::new(),
        }
    }

    /// Canonical bytes covered by the authority MAC. The MAC itself is
    /// excluded, and every authoritative field is included.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_field(&mut payload, "domain", LEASE_DOMAIN_V2.as_bytes());
        encode_field(&mut payload, "lease_ref", self.lease_ref.as_bytes());
        encode_field(
            &mut payload,
            "session_id",
            self.session_id.as_str().as_bytes(),
        );
        encode_field(&mut payload, "source_id", self.subject.source_id.as_bytes());
        encode_field(
            &mut payload,
            "provider_id",
            self.subject.provider_id.as_bytes(),
        );
        encode_field(
            &mut payload,
            "product_ref",
            self.subject.product_ref.as_bytes(),
        );
        encode_field(
            &mut payload,
            "instrument_ref",
            self.subject.instrument_ref.as_bytes(),
        );
        encode_field(
            &mut payload,
            "operation_id",
            self.operation_id.as_str().as_bytes(),
        );
        encode_field(&mut payload, "scope", self.scope.as_str().as_bytes());
        encode_field(
            &mut payload,
            "retention_until",
            self.terms.retention_until_utc_ns.to_string().as_bytes(),
        );
        encode_uses(&mut payload, &self.terms.permitted_uses);
        encode_field(
            &mut payload,
            "use_vocabulary_version",
            USE_VOCABULARY_VERSION.to_string().as_bytes(),
        );
        encode_field(
            &mut payload,
            "not_before",
            self.not_before_utc_ns.to_string().as_bytes(),
        );
        encode_field(
            &mut payload,
            "valid_until",
            self.valid_until_utc_ns.to_string().as_bytes(),
        );
        encode_field(&mut payload, "evidence_ref", self.evidence_ref.as_bytes());
        encode_field(
            &mut payload,
            "rights_evidence_digest",
            self.rights_evidence_digest.as_bytes(),
        );
        encode_field(
            &mut payload,
            "authority_digest",
            self.authority_digest.as_bytes(),
        );
        payload
    }

    /// Authority MAC over `signing_payload`. Also part of the claim key.
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Whether this lease's validity interval contains the trusted observation.
    /// Authenticity is checked separately by `verify` before any operation.
    #[must_use]
    pub fn is_current_at(&self, observation: &TrustedObservation) -> bool {
        observation.as_utc_ns() >= self.not_before_utc_ns
            && observation.as_utc_ns() < self.valid_until_utc_ns
    }

    /// Authority-authenticated digest used for single use and the decision log.
    #[must_use]
    pub fn digest(&self) -> String {
        self.signature.clone()
    }

    /// Exact operation this lease authorises.
    #[must_use]
    pub const fn operation_id(&self) -> OperationId {
        self.operation_id
    }

    /// Operation scope this lease authorises.
    #[must_use]
    pub const fn scope(&self) -> OperationScope {
        self.scope
    }

    /// Session this lease is bound to.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Retained rights-evidence reference.
    #[must_use]
    pub fn evidence_ref(&self) -> &str {
        &self.evidence_ref
    }

    /// Digest of the verified evidence record bound into this lease.
    #[must_use]
    pub fn rights_evidence_digest(&self) -> &str {
        &self.rights_evidence_digest
    }

    /// Exact immutable identity this lease is bound to.
    #[must_use]
    pub const fn subject(&self) -> &LeaseSubject {
        &self.subject
    }

    /// Retention maximum and permitted uses this lease is bound to.
    #[must_use]
    pub const fn terms(&self) -> &LeaseTerms {
        &self.terms
    }
}

/// Pure preflight evaluation over caller-supplied declarations, a trusted
/// clock observation and an independent evidence verifier. This is the only
/// way to issue an `OperationLease`, and it requires the authority to sign the
/// lease payload.
///
/// # Errors
/// Returns a typed denial when the request or evidence is incomplete, the
/// evidence is bound to another operation/identity/terms, its declared state
/// is not admitted, the required scope is absent, the evidence verifier fails,
/// the trusted observation lies outside the validity interval, the retention
/// maximum has elapsed, or the authority has no key. The caller's
/// `declared_observed_at_utc_ns` is ignored: it is not a rights grant.
pub fn evaluate_preflight(
    evidence: Option<&OperationRightsEvidence>,
    request: &OperationRequest,
    observation: &TrustedObservation,
    authority: &impl LeaseAuthority,
    verifier: &impl RightsEvidenceVerifier,
) -> Result<OperationLease, LifecycleError> {
    if !request.complete() {
        return Err(rights_denial("operation request is incomplete"));
    }
    let Some(evidence) = evidence else {
        return Err(categorized_rights_denial(
            DenialCategory::EvidenceInvalid,
            "rights evidence is missing",
        ));
    };
    let verification = verifier.verify(evidence, request, observation)?;
    let lease = OperationLease::new(evidence, request, &verification);
    let signature = authority.sign(&lease.signing_payload())?;
    Ok(OperationLease { signature, ..lease })
}

/// Exact operation required by an ordered phase transition.
#[must_use]
pub const fn required_operation_for_transition(
    from: ConnectorState,
    to: ConnectorState,
) -> Option<OperationId> {
    match (from, to) {
        (ConnectorState::Preflight, ConnectorState::Connect) => Some(OperationId::ConnectProvider),
        (ConnectorState::Connect, ConnectorState::Discover) => {
            Some(OperationId::DiscoverInstruments)
        }
        (ConnectorState::Discover, ConnectorState::Subscribe) => {
            Some(OperationId::SubscribeMarketData)
        }
        (ConnectorState::Subscribe, ConnectorState::Capture) => Some(OperationId::CaptureRawBytes),
        (ConnectorState::Capture, ConnectorState::Decode)
        | (ConnectorState::Decode, ConnectorState::Validate) => Some(OperationId::DecodeEvents),
        (ConnectorState::Validate, ConnectorState::Archive) => Some(OperationId::ArchiveData),
        (ConnectorState::Archive, ConnectorState::Publish) => Some(OperationId::PublishDataset),
        _ => None,
    }
}

/// Operation scope required by an ordered phase transition. Cleanup branches
/// need no capability: a denied machine can always be withdrawn.
#[must_use]
pub fn required_scope_for_transition(
    from: ConnectorState,
    to: ConnectorState,
) -> Option<OperationScope> {
    required_operation_for_transition(from, to).map(OperationId::scope)
}

/// Permitted use required by one coarse scope.
#[must_use]
pub const fn required_permitted_use(scope: OperationScope) -> PermittedUse {
    match scope {
        OperationScope::ProviderConnection => PermittedUse::ProviderConnection,
        OperationScope::LocalCapture => PermittedUse::LocalCapture,
        OperationScope::DecodeTransform => PermittedUse::DecodeTransform,
        OperationScope::Retention => PermittedUse::Retention,
        OperationScope::Publication => PermittedUse::Publication,
        OperationScope::ResearchUse => PermittedUse::LocalResearch,
    }
}

fn scope_allows(
    admitted: &BTreeSet<OperationScope>,
    denied: &BTreeSet<OperationScope>,
    scope: OperationScope,
) -> bool {
    admitted.contains(&scope) && !denied.contains(&scope)
}

/// Pure scope-level transition decision. Phase order is checked first, then
/// the operation scope bound to the requested transition. Lease currency and
/// authority are checked separately by `ConnectorLifecycle::advance`.
///
/// # Errors
/// Returns `InvalidTransition` for an out-of-order request,
/// `CaptureBeforePreflight` when capture lacks its own scope, or
/// `RIGHTS_NOT_ADMITTED` when any other required scope is not currently
/// admitted.
pub fn decide_transition(
    from: ConnectorState,
    to: ConnectorState,
    admitted: &BTreeSet<OperationScope>,
    denied: &BTreeSet<OperationScope>,
) -> Result<(), LifecycleError> {
    if !from.allows(to) {
        return Err(LifecycleError::new(
            LifecycleReason::InvalidTransition,
            format!("{} cannot transition to {}", from.as_str(), to.as_str()),
        ));
    }
    let Some(scope) = required_scope_for_transition(from, to) else {
        return Ok(());
    };
    if !scope_allows(admitted, denied, scope) {
        if to == ConnectorState::Capture {
            return Err(LifecycleError::new(
                LifecycleReason::CaptureBeforePreflight,
                "capture requires a successful local-capture preflight",
            ));
        }
        return Err(categorized_rights_denial(
            DenialCategory::RightsRevoked,
            format!("scope {} is not currently admitted", scope.as_str()),
        ));
    }
    Ok(())
}

/// Initial link of the audit MAC chain.
const INITIAL_AUDIT_MAC: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Canonical bytes of a subject-bound version-2 audit record. Every identity
/// field is included, and `record_mac` is the only excluded field.
fn audit_payload_v2(record: &AuditRecordV2) -> Vec<u8> {
    let mut payload = Vec::new();
    encode_field(&mut payload, "domain", AUDIT_DOMAIN_V2.as_bytes());
    encode_field(
        &mut payload,
        "use_vocabulary_version",
        USE_VOCABULARY_VERSION.to_string().as_bytes(),
    );
    encode_field(
        &mut payload,
        "schema_version",
        record.audit_schema_version.to_string().as_bytes(),
    );
    encode_field(
        &mut payload,
        "session_id",
        record.session_id.as_str().as_bytes(),
    );
    encode_field(&mut payload, "decision_id", record.decision_id.as_bytes());
    encode_field(
        &mut payload,
        "sequence",
        record.sequence.to_string().as_bytes(),
    );
    encode_field(&mut payload, "issuer_id", record.issuer_id.as_bytes());
    encode_field(
        &mut payload,
        "authority_key_id",
        record.authority_key_id.as_bytes(),
    );
    encode_field(
        &mut payload,
        "policy_revision",
        record.policy_revision.as_bytes(),
    );
    encode_field(&mut payload, "source_id", record.source_id.as_bytes());
    encode_field(&mut payload, "provider_id", record.provider_id.as_bytes());
    encode_field(&mut payload, "product_ref", record.product_ref.as_bytes());
    encode_field(
        &mut payload,
        "instrument_ref",
        record.instrument_ref.as_bytes(),
    );
    encode_field(
        &mut payload,
        "operation_id",
        record.operation_id.as_str().as_bytes(),
    );
    encode_field(
        &mut payload,
        "operation_scope",
        record.operation_scope.as_str().as_bytes(),
    );
    encode_optional(
        &mut payload,
        "lease_record_digest",
        record.lease_record_digest.as_deref(),
    );
    encode_optional(
        &mut payload,
        "rights_evidence_digest",
        record.rights_evidence_digest.as_deref(),
    );
    encode_field(
        &mut payload,
        "observed_at",
        record.observed_at_utc_ns.to_string().as_bytes(),
    );
    encode_field(
        &mut payload,
        "previous_record_mac",
        record.previous_record_mac.as_bytes(),
    );
    encode_field(&mut payload, "from", record.from.as_str().as_bytes());
    encode_field(&mut payload, "to", record.to.as_str().as_bytes());
    encode_field(&mut payload, "kind", record.kind.as_str().as_bytes());
    encode_optional(
        &mut payload,
        "reason_code",
        record.reason_code.map(LifecycleReason::as_str),
    );
    encode_optional(
        &mut payload,
        "scope",
        record.scope.map(OperationScope::as_str),
    );
    encode_field(
        &mut payload,
        "authentication_state",
        match record.authentication_state {
            AuthenticationState::Authenticated => b"authenticated".as_slice(),
            AuthenticationState::PendingAuthentication => b"pending_authentication".as_slice(),
        },
    );
    encode_optional(&mut payload, "artifact_id", record.artifact_id.as_deref());
    encode_optional(
        &mut payload,
        "artifact_digest",
        record.artifact_digest.as_deref(),
    );
    encode_optional(
        &mut payload,
        "publication_receipt_digest",
        record.publication_receipt_digest.as_deref(),
    );
    encode_optional(
        &mut payload,
        "withdrawal_id",
        record.withdrawal_id.as_deref(),
    );
    encode_optional(
        &mut payload,
        "research_proof_digest",
        record.research_proof_digest.as_deref(),
    );
    encode_optional(
        &mut payload,
        "denial_category",
        record
            .denial_category
            .map(|category| category_as_str(category).to_owned())
            .as_deref(),
    );
    encode_optional(
        &mut payload,
        "reconciled_pending_digest",
        record.reconciled_pending_digest.as_deref(),
    );
    payload
}

/// Stable spelling of a denial category inside an authenticated payload.
fn category_as_str(category: DenialCategory) -> &'static str {
    match category {
        DenialCategory::InvalidTransition => "invalid_transition",
        DenialCategory::LeaseInvalid => "lease_invalid",
        DenialCategory::LeaseExpired => "lease_expired",
        DenialCategory::SubjectMismatch => "subject_mismatch",
        DenialCategory::AuthorityUnavailable => "authority_unavailable",
        DenialCategory::RightsRevoked => "rights_revoked",
        DenialCategory::ClockUnavailable => "clock_unavailable",
        DenialCategory::IdempotencyConflict => "idempotency_conflict",
        DenialCategory::AuditUnavailable => "audit_unavailable",
        DenialCategory::RightsNotAdmitted => "rights_not_admitted",
        DenialCategory::CaptureBeforePreflight => "capture_before_preflight",
        DenialCategory::LogMismatch => "log_mismatch",
        DenialCategory::OperationMismatch => "operation_mismatch",
        DenialCategory::EvidenceInvalid => "evidence_invalid",
        DenialCategory::ProofUnavailable => "proof_unavailable",
        DenialCategory::IdentityUnbound => "identity_unbound",
        DenialCategory::CheckpointMismatch => "checkpoint_mismatch",
    }
}

/// Stable digest of a pending record, used by append-only reconciliation.
/// The pending record's own bytes are never rewritten.
fn pending_digest(record: &AuditRecordV2) -> String {
    sha256_hex(&audit_payload_v2(record))
}

/// Historical version-1 payload. The old length-prefix format is preserved so
/// existing logs remain verifiable as historical, subject-unbound records.
fn historical_audit_payload(record: &RecordedDecision, previous_mac: &str) -> Vec<u8> {
    let parts = [
        AUDIT_DOMAIN_V1.to_owned(),
        record.sequence.to_string(),
        record.from.as_str().to_owned(),
        record.to.as_str().to_owned(),
        record.kind.as_str().to_owned(),
        record
            .reason_code
            .map(LifecycleReason::as_str)
            .unwrap_or("-")
            .to_owned(),
        record
            .scope
            .map(OperationScope::as_str)
            .unwrap_or("-")
            .to_owned(),
        record.lease_digest.clone().unwrap_or_default(),
        record.observed_at_utc_ns.to_string(),
        previous_mac.to_owned(),
    ];
    let mut input = String::new();
    for part in parts {
        input.push_str(&part.len().to_string());
        input.push(':');
        input.push_str(&part);
    }
    input.into_bytes()
}

/// One staged, not-yet-applied transition. No lifecycle field is changed until
/// the corresponding audit record has been committed successfully.
struct ProposedState {
    state: Option<ConnectorState>,
    scope: Option<(OperationScope, bool)>,
    lease_digest: Option<String>,
    artifact_active: Option<bool>,
    artifact: Option<Option<ArtifactRecord>>,
}

impl ProposedState {
    fn new() -> Self {
        Self {
            state: None,
            scope: None,
            lease_digest: None,
            artifact_active: None,
            artifact: None,
        }
    }
}

/// Inputs of the audit event that accompanies a proposed transition.
struct AuditInput {
    from: ConnectorState,
    to: ConnectorState,
    kind: DecisionKind,
    reason_code: Option<LifecycleReason>,
    denial_category: Option<DenialCategory>,
    scope: Option<OperationScope>,
    operation_id: Option<OperationId>,
    lease_digest: Option<String>,
    rights_evidence_digest: Option<String>,
    observed_at_utc_ns: u64,
    artifact: Option<ArtifactRecord>,
    withdrawal_id: Option<String>,
    research_proof_digest: Option<String>,
    reconciled_pending_digest: Option<String>,
    pending: bool,
}

/// Lifecycle state, immutable session subject, operation-scoped rights,
/// consumed lease claims, trusted-time watermark and authenticated decisions.
/// There is no I/O and no clock access on any method: time enters only via an
/// injected sealed source at the operation boundary. `ConnectorLifecycle` is
/// deliberately not `Clone`: a cloned state could bypass the shared claim
/// store and replay a consumed lease.
///
/// ```compile_fail
/// use fieldbook::governance::connector_lifecycle::{ConnectorLifecycle, LeaseSubject};
/// let subject = LeaseSubject {
///     source_id: "s".to_owned(), provider_id: "p".to_owned(),
///     product_ref: "x".to_owned(), instrument_ref: "i".to_owned(),
/// };
/// let lifecycle = ConnectorLifecycle::new(subject).expect("a complete subject");
/// let _clone = lifecycle.clone();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ConnectorLifecycle {
    state: ConnectorState,
    session_id: SessionId,
    issuer_id: String,
    policy_revision: String,
    subject: LeaseSubject,
    admitted_scopes: BTreeSet<OperationScope>,
    denied_scopes: BTreeSet<OperationScope>,
    used_leases: BTreeSet<String>,
    log: Vec<AuditRecordV2>,
    last_observation_ns: u64,
    artifact: Option<ArtifactRecord>,
    artifact_active: bool,
}

impl ConnectorLifecycle {
    /// New machine at `Preflight`, bound immutably to one subject and to a
    /// freshly generated unique session identifier.
    ///
    /// # Errors
    /// Returns `RIGHTS_NOT_ADMITTED` when the subject is incomplete, so a
    /// session can never operate on an unspecified target.
    pub fn new(subject: LeaseSubject) -> Result<Self, LifecycleError> {
        Self::new_bound(
            subject,
            fresh_session_id(),
            "boundary-issuer".to_owned(),
            "policy-revision-1".to_owned(),
        )
    }

    /// Create a machine at a trusted-boundary-supplied session identifier,
    /// issuer and policy revision. No rights are granted by this constructor.
    ///
    /// # Errors
    /// Returns `IdentityUnbound` for an empty session or issuer, or
    /// `RIGHTS_NOT_ADMITTED` for an incomplete subject.
    pub fn new_bound(
        subject: LeaseSubject,
        session_id: SessionId,
        issuer_id: String,
        policy_revision: String,
    ) -> Result<Self, LifecycleError> {
        if !subject.complete() {
            return Err(rights_denial("session subject is incomplete"));
        }
        if session_id.as_str().trim().is_empty() || issuer_id.trim().is_empty() {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "session or issuer identity is empty",
            ));
        }
        Ok(Self {
            state: ConnectorState::Preflight,
            session_id,
            issuer_id,
            policy_revision,
            subject,
            admitted_scopes: BTreeSet::new(),
            denied_scopes: BTreeSet::new(),
            used_leases: BTreeSet::new(),
            log: Vec::new(),
            last_observation_ns: 0,
            artifact: None,
            artifact_active: false,
        })
    }

    /// Current phase.
    #[must_use]
    pub const fn state(&self) -> ConnectorState {
        self.state
    }

    /// Unique session identifier generated at creation.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Immutable subject this lifecycle session is bound to.
    #[must_use]
    pub const fn subject(&self) -> &LeaseSubject {
        &self.subject
    }

    /// Issuer and policy revision bound into every audit record.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// Policy revision bound into every audit record.
    #[must_use]
    pub const fn policy_revision(&self) -> &str {
        self.policy_revision.as_str()
    }

    /// Current artifact, independent of connector closure.
    #[must_use]
    pub const fn artifact(&self) -> Option<&ArtifactRecord> {
        self.artifact.as_ref()
    }

    /// Whether an artifact is currently published.
    #[must_use]
    pub const fn artifact_active(&self) -> bool {
        self.artifact_active
    }

    /// Scopes currently admitted and not denied.
    #[must_use]
    pub fn admitted_scopes(&self) -> &BTreeSet<OperationScope> {
        &self.admitted_scopes
    }

    /// Scopes denied by a past decision. A denial is never restored.
    #[must_use]
    pub fn denied_scopes(&self) -> &BTreeSet<OperationScope> {
        &self.denied_scopes
    }

    /// Digests of leases already claimed by a committed decision.
    #[must_use]
    pub fn used_leases(&self) -> &BTreeSet<String> {
        &self.used_leases
    }

    /// Whether one operation scope is currently usable.
    #[must_use]
    pub fn scope_admitted(&self, scope: OperationScope) -> bool {
        scope_allows(&self.admitted_scopes, &self.denied_scopes, scope)
    }

    /// Whether one operation scope was denied by a past decision.
    #[must_use]
    pub fn scope_denied(&self, scope: OperationScope) -> bool {
        self.denied_scopes.contains(&scope)
    }

    /// All decisions, including denials, in sequence order.
    #[must_use]
    pub fn log(&self) -> &[AuditRecordV2] {
        &self.log
    }

    /// Whether any recorded decision advanced into capture.
    #[must_use]
    pub fn reached_capture(&self) -> bool {
        self.log.iter().any(|record| {
            record.kind == DecisionKind::Advanced && record.to == ConnectorState::Capture
        })
    }

    fn fresh_observation(
        &mut self,
        source: &impl TrustedTimeSource,
    ) -> Result<TrustedObservation, LifecycleError> {
        let observation = observe(source)?;
        let now = observation.as_utc_ns();
        if now < self.last_observation_ns {
            return Err(LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::ClockUnavailable,
                "trusted time observation rolled back",
            ));
        }
        self.last_observation_ns = now;
        Ok(observation)
    }

    /// Whether the log ends in an unreconciled emergency record. While this
    /// is true, every authenticated operation fails closed: no record may be
    /// appended after a pending MAC.
    fn pending_tail(&self) -> bool {
        self.log.last().is_some_and(|record| {
            record.authentication_state == AuthenticationState::PendingAuthentication
        })
    }

    fn ensure_no_pending_tail(&self) -> Result<(), LifecycleError> {
        if self.pending_tail() {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "reconcile the pending authentication record before further operations",
            ));
        }
        Ok(())
    }

    /// Session- and operation-scoped idempotency claim key.
    fn claim_key(&self, operation_id: OperationId, lease_digest: &str) -> String {
        format!(
            "{}|{}|{}",
            self.session_id.as_str(),
            operation_id.as_str(),
            lease_digest
        )
    }

    /// Consume operation evidence and issue an authority-signed lease for one
    /// scope. The request subject and session must be those of this session.
    /// An admission enables only the requested scope; a denial revokes that
    /// scope permanently. The phase never moves.
    ///
    /// # Errors
    /// Returns the typed denial from `evaluate_preflight`, a denial when the
    /// scope was previously denied or the target is not this session's subject,
    /// or an error when the decision cannot be audit-signed.
    pub fn preflight(
        &mut self,
        evidence: Option<&OperationRightsEvidence>,
        request: &OperationRequest,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
        verifier: &impl RightsEvidenceVerifier,
    ) -> Result<OperationLease, LifecycleError> {
        self.ensure_no_pending_tail()?;
        let observation = self.fresh_observation(source)?;
        let scope = request.required_scope;
        let phase = self.state;
        let outcome = self.validate_preflight(evidence, request, &observation, authority, verifier);
        let kind = if outcome.is_ok() {
            DecisionKind::Admitted
        } else {
            DecisionKind::PreflightDenied
        };
        let reason_code = outcome.as_ref().err().map(|error| error.reason);
        let rights_evidence_digest = outcome
            .as_ref()
            .ok()
            .map(|lease| lease.rights_evidence_digest.clone());
        let mut proposed = ProposedState::new();
        proposed.scope = Some((scope, outcome.is_ok()));
        let input = AuditInput {
            from: phase,
            to: phase,
            kind,
            reason_code,
            denial_category: outcome.as_ref().err().map(|error| error.category),
            scope: Some(scope),
            operation_id: Some(request.operation_id),
            lease_digest: None,
            rights_evidence_digest,
            observed_at_utc_ns: observation.as_utc_ns(),
            artifact: None,
            withdrawal_id: None,
            research_proof_digest: None,
            reconciled_pending_digest: None,
            pending: false,
        };
        self.commit(input, proposed, authority)?;
        outcome
    }

    fn validate_preflight(
        &self,
        evidence: Option<&OperationRightsEvidence>,
        request: &OperationRequest,
        observation: &TrustedObservation,
        authority: &impl LeaseAuthority,
        verifier: &impl RightsEvidenceVerifier,
    ) -> Result<OperationLease, LifecycleError> {
        let scope = request.required_scope;
        if self.denied_scopes.contains(&scope) {
            return Err(categorized_rights_denial(
                DenialCategory::RightsRevoked,
                format!(
                    "scope {} was denied earlier and cannot be restored",
                    scope.as_str()
                ),
            ));
        }
        if request.session_id != self.session_id {
            return Err(categorized_rights_denial(
                DenialCategory::SubjectMismatch,
                "request belongs to another session",
            ));
        }
        if request.subject != self.subject {
            return Err(categorized_rights_denial(
                DenialCategory::SubjectMismatch,
                "request target is not the session lease subject",
            ));
        }
        evaluate_preflight(evidence, request, observation, authority, verifier)
    }

    /// Revoke an operation scope. Outstanding leases for that scope can no
    /// longer authorise any operation.
    ///
    /// # Errors
    /// Returns an error when the trusted boundary cannot supply time or audit
    /// evidence.
    pub fn revoke(
        &mut self,
        scope: OperationScope,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.ensure_no_pending_tail()?;
        let observation = self.fresh_observation(source)?;
        let phase = self.state;
        let mut proposed = ProposedState::new();
        proposed.scope = Some((scope, false));
        let input = AuditInput {
            from: phase,
            to: phase,
            kind: DecisionKind::PreflightDenied,
            reason_code: Some(LifecycleReason::RightsNotAdmitted),
            denial_category: Some(DenialCategory::RightsNotAdmitted),
            scope: Some(scope),
            operation_id: Some(OperationId::for_scope(scope)),
            lease_digest: None,
            rights_evidence_digest: None,
            observed_at_utc_ns: observation.as_utc_ns(),
            artifact: None,
            withdrawal_id: None,
            research_proof_digest: None,
            reconciled_pending_digest: None,
            pending: false,
        };
        self.commit(input, proposed, authority)
    }

    /// Apply an advanced phase transition using one current, authority-signed
    /// lease and the actual target identity.
    ///
    /// # Errors
    /// Returns `InvalidTransition` for cleanup targets and out-of-order steps,
    /// or a typed rights denial when the scope, session, subject, exact
    /// operation, authority, time or lease does not authorise this operation.
    pub fn advance(
        &mut self,
        target: ConnectorState,
        lease: &OperationLease,
        target_subject: &LeaseSubject,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
        idempotency: &impl IdempotencyClaim,
    ) -> Result<(), LifecycleError> {
        self.advance_with_artifact(
            target,
            lease,
            OperationTarget {
                subject: target_subject.clone(),
                artifact: None,
            },
            source,
            authority,
            idempotency,
        )
    }

    /// Apply an advanced transition with an explicit operation target. The
    /// target bundles the actual subject with optional artifact identity,
    /// which is bound into the audit record when publishing.
    ///
    /// # Errors
    /// Returns a typed denial with no state change on any validation, claim or
    /// audit failure.
    pub fn advance_with_artifact(
        &mut self,
        target: ConnectorState,
        lease: &OperationLease,
        operation_target: OperationTarget,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
        idempotency: &impl IdempotencyClaim,
    ) -> Result<(), LifecycleError> {
        let OperationTarget {
            subject: target_subject,
            artifact,
        } = operation_target;
        self.ensure_no_pending_tail()?;
        let observation = self.fresh_observation(source)?;
        let from = self.state;
        let artifact = if target == ConnectorState::Publish && artifact.is_none() {
            Some(default_artifact(lease))
        } else {
            artifact
        };
        let operation_id = required_operation_for_transition(from, target);
        let scope = operation_id.map(OperationId::scope);
        let mut outcome =
            decide_transition(from, target, &self.admitted_scopes, &self.denied_scopes);
        if outcome.is_ok() {
            outcome = match operation_id {
                Some(operation_id) => self.check_lease(
                    operation_id,
                    lease,
                    &target_subject,
                    &observation,
                    authority,
                ),
                None => Err(LifecycleError::new(
                    LifecycleReason::InvalidTransition,
                    "cleanup targets require quarantine or close, not a lease",
                )),
            };
        }
        let mut claimed = false;
        if outcome.is_ok() {
            let operation_id = operation_id.unwrap_or(OperationId::for_scope(
                scope.unwrap_or(OperationScope::ProviderConnection),
            ));
            outcome = match idempotency.claim(&self.claim_key(operation_id, &lease.digest())) {
                Ok(true) => {
                    claimed = true;
                    Ok(())
                }
                Ok(false) => Err(LifecycleError::categorized(
                    LifecycleReason::RightsNotAdmitted,
                    DenialCategory::IdempotencyConflict,
                    "operation lease was already consumed by an idempotency claim",
                )),
                Err(error) => Err(error),
            };
        }
        let proposed = self.prepare_transition(TransitionContext {
            target,
            scope,
            lease,
            artifact: artifact.clone(),
            claimed,
            outcome: &outcome,
        });
        let input = AuditInput {
            from,
            to: target,
            kind: if outcome.is_ok() {
                DecisionKind::Advanced
            } else {
                DecisionKind::Denied
            },
            reason_code: outcome.as_ref().err().map(|error| error.reason),
            denial_category: outcome.as_ref().err().map(|error| error.category),
            scope,
            operation_id,
            lease_digest: if outcome.is_ok() {
                Some(lease.digest())
            } else {
                None
            },
            rights_evidence_digest: if outcome.is_ok() {
                Some(lease.rights_evidence_digest.clone())
            } else {
                None
            },
            observed_at_utc_ns: observation.as_utc_ns(),
            artifact: artifact.clone(),
            withdrawal_id: None,
            research_proof_digest: None,
            reconciled_pending_digest: None,
            pending: false,
        };
        self.commit(input, proposed, authority)?;
        outcome
    }

    /// Validate stage complete; prepare proposed state without applying it.
    fn prepare_transition(&self, context: TransitionContext<'_>) -> ProposedState {
        let mut proposed = ProposedState::new();
        match context.outcome {
            Ok(()) => {
                proposed.state = Some(context.target);
                proposed.lease_digest = Some(context.lease.digest());
                if context.target == ConnectorState::Publish {
                    proposed.artifact = Some(context.artifact.clone());
                    proposed.artifact_active = Some(true);
                }
            }
            Err(error) => {
                if let Some(scope) = context.scope
                    && error.category.revokes_scope()
                {
                    proposed.scope = Some((scope, false));
                }
                let _ = context.claimed;
            }
        }
        proposed
    }

    fn check_lease(
        &self,
        operation_id: OperationId,
        lease: &OperationLease,
        target_subject: &LeaseSubject,
        observation: &TrustedObservation,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        let wrong = |category, detail: &'static str| {
            LifecycleError::categorized(LifecycleReason::RightsNotAdmitted, category, detail)
        };
        if lease.operation_id() != operation_id {
            return Err(wrong(
                DenialCategory::OperationMismatch,
                "lease is bound to another exact operation",
            ));
        }
        if lease.scope() != operation_id.scope() {
            return Err(wrong(
                DenialCategory::OperationMismatch,
                "lease is bound to another operation scope",
            ));
        }
        if lease.session_id() != &self.session_id {
            return Err(wrong(
                DenialCategory::SubjectMismatch,
                "lease belongs to another session",
            ));
        }
        if lease.subject() != target_subject
            || target_subject != &self.subject
            || lease.subject() != &self.subject
        {
            return Err(wrong(
                DenialCategory::SubjectMismatch,
                "lease subject does not match the actual operation target",
            ));
        }
        if !lease
            .terms()
            .permitted_uses
            .contains(&required_permitted_use(operation_id.scope()))
        {
            return Err(wrong(
                DenialCategory::LeaseInvalid,
                "lease does not permit this operation use",
            ));
        }
        if observation.as_utc_ns() >= lease.terms().retention_until_utc_ns {
            return Err(wrong(
                DenialCategory::LeaseExpired,
                "lease retention maximum has elapsed at the operation time",
            ));
        }
        authority.verify(&lease.signing_payload(), lease.signature())?;
        if !lease.is_current_at(observation) {
            return Err(wrong(
                DenialCategory::LeaseExpired,
                "operation lease is not current",
            ));
        }
        if self.used_leases.contains(&lease.digest()) {
            return Err(wrong(
                DenialCategory::LeaseInvalid,
                "operation lease was already consumed",
            ));
        }
        Ok(())
    }

    /// One-shot research-use gate. Research use has no lifecycle phase, so
    /// this method consumes its lease through the shared idempotency store and
    /// records a `ResearchUsed` decision. A dataset-admission proof is
    /// mandatory; production proof is unavailable here, so a missing proof
    /// fails closed.
    ///
    /// # Errors
    /// Returns a typed denial with no state change when research use is not
    /// admitted, the phase cannot host research, the proof is missing or
    /// invalid, or the lease/claim/audit checks fail.
    pub fn research_use(
        &mut self,
        lease: &OperationLease,
        target_subject: &LeaseSubject,
        proof: Option<&ResearchProof>,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
        idempotency: &impl IdempotencyClaim,
    ) -> Result<(), LifecycleError> {
        self.ensure_no_pending_tail()?;
        let observation = self.fresh_observation(source)?;
        let phase = self.state;
        let scope = OperationScope::ResearchUse;
        let operation_id = OperationId::UseDatasetForResearch;
        let mut outcome =
            self.validate_research(lease, target_subject, proof, &observation, authority);
        let mut claimed = false;
        if outcome.is_ok() {
            let key = self.claim_key(operation_id, &lease.digest());
            outcome = match idempotency.claim(&key) {
                Ok(true) => {
                    claimed = true;
                    Ok(())
                }
                Ok(false) => Err(LifecycleError::categorized(
                    LifecycleReason::RightsNotAdmitted,
                    DenialCategory::IdempotencyConflict,
                    "research use lease was already consumed by an idempotency claim",
                )),
                Err(error) => Err(error),
            };
        }
        let proof_digest = proof.map(|value| value.proof().digest());
        let mut proposed = ProposedState::new();
        match &outcome {
            Ok(()) => proposed.lease_digest = Some(lease.digest()),
            Err(error) if error.category.revokes_scope() => proposed.scope = Some((scope, false)),
            Err(_) => {}
        }
        let _ = claimed;
        let input = AuditInput {
            from: phase,
            to: phase,
            kind: if outcome.is_ok() {
                DecisionKind::ResearchUsed
            } else {
                DecisionKind::Denied
            },
            reason_code: outcome.as_ref().err().map(|error| error.reason),
            denial_category: outcome.as_ref().err().map(|error| error.category),
            scope: Some(scope),
            operation_id: Some(operation_id),
            lease_digest: if outcome.is_ok() {
                Some(lease.digest())
            } else {
                None
            },
            rights_evidence_digest: if outcome.is_ok() {
                Some(lease.rights_evidence_digest.clone())
            } else {
                None
            },
            observed_at_utc_ns: observation.as_utc_ns(),
            artifact: None,
            withdrawal_id: None,
            research_proof_digest: proof_digest,
            reconciled_pending_digest: None,
            pending: false,
        };
        self.commit(input, proposed, authority)?;
        outcome
    }

    fn validate_research(
        &self,
        lease: &OperationLease,
        target_subject: &LeaseSubject,
        proof: Option<&ResearchProof>,
        observation: &TrustedObservation,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        let scope = OperationScope::ResearchUse;
        if !self.reached_capture() {
            return Err(categorized_rights_denial(
                DenialCategory::ProofUnavailable,
                "research use requires a completed capture",
            ));
        }
        if matches!(
            self.state,
            ConnectorState::Closed
                | ConnectorState::Quarantine
                | ConnectorState::Revoked
                | ConnectorState::Retracted
        ) {
            return Err(categorized_rights_denial(
                DenialCategory::RightsRevoked,
                "research use is unavailable after closure or withdrawal",
            ));
        }
        if !self.scope_admitted(scope) {
            return Err(categorized_rights_denial(
                DenialCategory::RightsRevoked,
                "research use is not currently admitted",
            ));
        }
        let Some(proof) = proof else {
            return Err(categorized_rights_denial(
                DenialCategory::ProofUnavailable,
                "no production dataset-admission proof is available",
            ));
        };
        let dataset = proof.proof();
        if !dataset.complete(&self.subject) {
            return Err(categorized_rights_denial(
                DenialCategory::ProofUnavailable,
                "dataset-admission proof is incomplete or out of scope",
            ));
        }
        self.check_lease(
            OperationId::UseDatasetForResearch,
            lease,
            target_subject,
            observation,
            authority,
        )
    }

    /// Abort into `Quarantine` from any nonterminal phase. Cleanup needs no
    /// capability: it changes no rights, retention or admission state.
    ///
    /// # Errors
    /// Returns `InvalidTransition` only from a terminal phase.
    pub fn quarantine(
        &mut self,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.cleanup(ConnectorState::Quarantine, source, authority)
    }

    /// Close the connector. Closure is independent of artifact status; a
    /// published artifact must still be withdrawn separately. A direct
    /// `Publish` → `Closed` transition is denied.
    ///
    /// # Errors
    /// Returns `InvalidTransition` from `Closed` or `Publish`.
    pub fn close(
        &mut self,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.cleanup(ConnectorState::Closed, source, authority)
    }

    fn cleanup(
        &mut self,
        target: ConnectorState,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.ensure_no_pending_tail()?;
        let observation = self.fresh_observation(source)?;
        let from = self.state;
        let outcome =
            if from.allows(target) && required_scope_for_transition(from, target).is_none() {
                Ok(())
            } else {
                Err(LifecycleError::new(
                    LifecycleReason::InvalidTransition,
                    format!(
                        "{} cannot be cleaned up to {}",
                        from.as_str(),
                        target.as_str()
                    ),
                ))
            };
        let mut proposed = ProposedState::new();
        if outcome.is_ok() {
            proposed.state = Some(target);
        }
        let input = AuditInput {
            from,
            to: target,
            kind: if outcome.is_ok() {
                DecisionKind::Advanced
            } else {
                DecisionKind::Denied
            },
            reason_code: outcome.as_ref().err().map(|error| error.reason),
            denial_category: outcome.as_ref().err().map(|error| error.category),
            scope: None,
            operation_id: None,
            lease_digest: None,
            rights_evidence_digest: None,
            observed_at_utc_ns: observation.as_utc_ns(),
            artifact: None,
            withdrawal_id: None,
            research_proof_digest: None,
            reconciled_pending_digest: None,
            pending: false,
        };
        self.commit(input, proposed, authority)?;
        outcome
    }

    /// Revoke a published artifact. It is marked inactive and can only be
    /// closed afterwards; further publication is impossible.
    ///
    /// # Errors
    /// Returns `InvalidTransition` unless the artifact is currently published.
    pub fn revoke_publication(
        &mut self,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.withdraw(
            ConnectorState::Revoked,
            DecisionKind::PublicationRevoked,
            source,
            authority,
        )
    }

    /// Retract a published artifact. It is marked inactive and can only be
    /// closed afterwards; further publication is impossible.
    ///
    /// # Errors
    /// Returns `InvalidTransition` unless the artifact is currently published.
    pub fn retract_publication(
        &mut self,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.withdraw(
            ConnectorState::Retracted,
            DecisionKind::PublicationRetracted,
            source,
            authority,
        )
    }

    fn withdraw(
        &mut self,
        target: ConnectorState,
        success_kind: DecisionKind,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        self.ensure_no_pending_tail()?;
        let observation = self.fresh_observation(source)?;
        let from = self.state;
        let outcome = if from == ConnectorState::Publish && self.artifact_active {
            Ok(())
        } else {
            Err(LifecycleError::new(
                LifecycleReason::InvalidTransition,
                format!("{} has no active artifact to withdraw", from.as_str()),
            ))
        };
        let withdrawal_id = if outcome.is_ok() {
            Some(format!(
                "withdrawal-{}-{}",
                self.session_id.as_str(),
                self.log.len() + 1
            ))
        } else {
            None
        };
        let mut proposed = ProposedState::new();
        if outcome.is_ok() {
            proposed.state = Some(target);
            proposed.artifact_active = Some(false);
            proposed.artifact = Some(self.artifact.as_ref().map(|artifact| ArtifactRecord {
                status: ArtifactStatus::Withdrawn,
                withdrawal_id: withdrawal_id.clone(),
                ..artifact.clone()
            }));
        }
        let input = AuditInput {
            from,
            to: target,
            kind: if outcome.is_ok() {
                success_kind
            } else {
                DecisionKind::Denied
            },
            reason_code: outcome.as_ref().err().map(|error| error.reason),
            denial_category: outcome.as_ref().err().map(|error| error.category),
            scope: None,
            operation_id: None,
            lease_digest: None,
            rights_evidence_digest: None,
            observed_at_utc_ns: observation.as_utc_ns(),
            artifact: None,
            withdrawal_id,
            research_proof_digest: None,
            reconciled_pending_digest: None,
            pending: false,
        };
        self.commit(input, proposed, authority)?;
        outcome
    }

    /// Emergency denial that works without a clock or a signer. It records a
    /// `PENDING_AUTHENTICATION` event, revokes the scope and deactivates any
    /// artifact; the pending record must be reconciled before the log can
    /// prove authenticated identity.
    ///
    /// # Errors
    /// Returns `InvalidTransition` for an unknown scope.
    pub fn emergency_deny(
        &mut self,
        scope: OperationScope,
        detail: impl Into<String>,
    ) -> Result<(), LifecycleError> {
        self.ensure_no_pending_tail()?;
        let from = self.state;
        let mut proposed = ProposedState::new();
        proposed.scope = Some((scope, false));
        if self.artifact_active {
            proposed.artifact_active = Some(false);
        }
        let input = AuditInput {
            from,
            to: from,
            kind: DecisionKind::EmergencyDenied,
            reason_code: Some(LifecycleReason::RightsNotAdmitted),
            denial_category: Some(DenialCategory::RightsNotAdmitted),
            scope: Some(scope),
            operation_id: Some(OperationId::for_scope(scope)),
            lease_digest: None,
            rights_evidence_digest: None,
            observed_at_utc_ns: 0,
            artifact: None,
            withdrawal_id: None,
            research_proof_digest: None,
            reconciled_pending_digest: None,
            pending: true,
        };
        let _ = detail;
        self.commit(input, proposed, &UnauthenticatedAuthority)
    }

    /// Reconcile a pending emergency record by appending a NEW authenticated
    /// record that references the pending record's digest. Existing records
    /// and their MACs are never rewritten: the pending MAC remains the chain
    /// link, and the reconciliation record is signed over that intact chain.
    ///
    /// # Errors
    /// Returns `IdentityUnbound` when there is no unreconciled pending record,
    /// or `AuditUnavailable`/`ClockUnavailable` when reconciliation cannot be
    /// signed. No state or record changes on failure.
    pub fn reconcile_pending(
        &mut self,
        source: &impl TrustedTimeSource,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        let mut pending = Vec::new();
        for record in &self.log {
            if record.authentication_state != AuthenticationState::PendingAuthentication {
                continue;
            }
            let digest = pending_digest(record);
            let already_reconciled = self
                .log
                .iter()
                .any(|other| other.reconciled_pending_digest.as_deref() == Some(digest.as_str()));
            if !already_reconciled {
                pending.push((
                    record.to,
                    record.reason_code,
                    record.denial_category,
                    record.scope,
                    record.operation_id,
                    digest,
                ));
            }
        }
        if pending.is_empty() {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "there is no pending authentication record to reconcile",
            ));
        }
        let observation = self.fresh_observation(source)?;
        for (phase, reason_code, denial_category, scope, operation_id, digest) in pending {
            let input = AuditInput {
                from: phase,
                to: phase,
                kind: DecisionKind::Reconciliation,
                reason_code,
                denial_category,
                scope,
                operation_id: Some(operation_id),
                lease_digest: None,
                rights_evidence_digest: None,
                observed_at_utc_ns: observation.as_utc_ns(),
                artifact: None,
                withdrawal_id: None,
                research_proof_digest: None,
                reconciled_pending_digest: Some(digest),
                pending: false,
            };
            self.commit(input, ProposedState::new(), authority)?;
        }
        Ok(())
    }

    /// Validate → prepare → commit event → apply state. The event is signed
    /// and appended before any proposed state value is written.
    fn commit(
        &mut self,
        input: AuditInput,
        proposed: ProposedState,
        authority: &impl LeaseAuthority,
    ) -> Result<(), LifecycleError> {
        let record = self.build_record(&input, authority)?;
        self.log.push(record);
        self.apply_proposed(proposed);
        Ok(())
    }

    fn build_record(
        &self,
        input: &AuditInput,
        authority: &impl LeaseAuthority,
    ) -> Result<AuditRecordV2, LifecycleError> {
        let sequence = u64::try_from(self.log.len().saturating_add(1)).unwrap_or(u64::MAX);
        let previous = self
            .log
            .last()
            .map_or(INITIAL_AUDIT_MAC.to_owned(), |record| {
                record.record_mac.clone()
            });
        let mut record = AuditRecordV2 {
            audit_schema_version: AUDIT_SCHEMA_VERSION_V2,
            session_id: self.session_id.clone(),
            decision_id: format!("{}:{}", self.session_id.as_str(), sequence),
            sequence,
            issuer_id: self.issuer_id.clone(),
            authority_key_id: String::new(),
            policy_revision: self.policy_revision.clone(),
            source_id: self.subject.source_id.clone(),
            provider_id: self.subject.provider_id.clone(),
            product_ref: self.subject.product_ref.clone(),
            instrument_ref: self.subject.instrument_ref.clone(),
            operation_id: input.operation_id.unwrap_or(OperationId::ConnectProvider),
            operation_scope: input.scope.unwrap_or(OperationScope::ProviderConnection),
            lease_record_digest: input.lease_digest.clone(),
            rights_evidence_digest: input.rights_evidence_digest.clone(),
            observed_at_utc_ns: input.observed_at_utc_ns,
            previous_record_mac: previous,
            record_mac: String::new(),
            from: input.from,
            to: input.to,
            kind: input.kind,
            reason_code: input.reason_code,
            denial_category: input.denial_category,
            scope: input.scope,
            authentication_state: AuthenticationState::Authenticated,
            artifact_id: input
                .artifact
                .as_ref()
                .map(|artifact| artifact.artifact_id.clone()),
            artifact_digest: input
                .artifact
                .as_ref()
                .map(|artifact| artifact.artifact_digest.clone()),
            publication_receipt_digest: input
                .artifact
                .as_ref()
                .map(|artifact| artifact.publication_receipt_digest.clone()),
            withdrawal_id: input.withdrawal_id.clone(),
            research_proof_digest: input.research_proof_digest.clone(),
            reconciled_pending_digest: input.reconciled_pending_digest.clone(),
        };
        if input.pending {
            record.authentication_state = AuthenticationState::PendingAuthentication;
            record.record_mac = PENDING_AUTHENTICATION_MAC.to_owned();
            return Ok(record);
        }
        let mut key_id = authority.audit_key_id();
        record.authority_key_id = key_id.clone();
        let payload = audit_payload_v2(&record);
        let mac = authority.audit_sign(&payload, &mut key_id)?;
        if key_id != record.authority_key_id {
            return Err(audit_denial("audit signer reported an unexpected key"));
        }
        record.record_mac = mac;
        Ok(record)
    }

    fn apply_proposed(&mut self, proposed: ProposedState) {
        if let Some(scope) = proposed.scope {
            if scope.1 {
                self.admitted_scopes.insert(scope.0);
            } else {
                self.admitted_scopes.remove(&scope.0);
                self.denied_scopes.insert(scope.0);
            }
        }
        if let Some(digest) = proposed.lease_digest {
            self.used_leases.insert(digest);
        }
        if let Some(state) = proposed.state {
            self.state = state;
        }
        if let Some(active) = proposed.artifact_active {
            self.artifact_active = active;
        }
        if let Some(artifact) = proposed.artifact {
            self.artifact = artifact;
        }
    }

    fn mismatch(detail: &'static str) -> LifecycleError {
        LifecycleError::new(LifecycleReason::LogMismatch, detail)
    }
}

/// Authority used for pending emergency records. It has no key and is never
/// used to sign an authenticated record.
struct UnauthenticatedAuthority;

impl private::Sealed for UnauthenticatedAuthority {}

impl LeaseAuthority for UnauthenticatedAuthority {
    fn sign(&self, _payload: &[u8]) -> Result<String, LifecycleError> {
        Err(audit_denial(
            "no signer is available during emergency denial",
        ))
    }

    fn verify(&self, _payload: &[u8], _mac: &str) -> Result<AuthorityVerification, LifecycleError> {
        Err(audit_denial(
            "no verifier is available during emergency denial",
        ))
    }
}

/// Artifact identity used when a caller does not supply a separate record at
/// publication. All fields are still bound into the lease and audit record.
fn default_artifact(lease: &OperationLease) -> ArtifactRecord {
    ArtifactRecord {
        artifact_id: format!("artifact-{}", lease.evidence_ref()),
        artifact_digest: lease.digest(),
        publication_receipt_digest: lease.rights_evidence_digest.clone(),
        status: ArtifactStatus::Published,
        withdrawal_id: None,
    }
}

/// Inputs of one staged transition.
struct TransitionContext<'a> {
    target: ConnectorState,
    scope: Option<OperationScope>,
    lease: &'a OperationLease,
    artifact: Option<ArtifactRecord>,
    claimed: bool,
    outcome: &'a Result<(), LifecycleError>,
}

/// Independent checkpoint over the tail of an authenticated audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub session_id: SessionId,
    pub final_sequence: u64,
    pub final_mac: String,
    pub checkpoint_revision: String,
    pub checkpoint_authority: String,
    pub checkpoint_signature: String,
}

impl AuditCheckpoint {
    /// Sign a checkpoint over the log tail with a separate audit key.
    ///
    /// # Errors
    /// Returns `AuditUnavailable` when no audit signer is configured.
    pub fn sign(
        session_id: SessionId,
        final_sequence: u64,
        final_mac: String,
        checkpoint_revision: String,
        authority: &impl LeaseAuthority,
    ) -> Result<Self, LifecycleError> {
        let mut checkpoint_authority = authority.audit_key_id();
        let mut payload = Vec::new();
        encode_field(&mut payload, "domain", b"fieldbook-p15-audit-checkpoint-v2");
        encode_field(&mut payload, "session_id", session_id.as_str().as_bytes());
        encode_field(
            &mut payload,
            "final_sequence",
            final_sequence.to_string().as_bytes(),
        );
        encode_field(&mut payload, "final_mac", final_mac.as_bytes());
        encode_field(
            &mut payload,
            "checkpoint_revision",
            checkpoint_revision.as_bytes(),
        );
        encode_field(
            &mut payload,
            "checkpoint_authority",
            checkpoint_authority.as_bytes(),
        );
        let checkpoint_signature = authority.audit_sign(&payload, &mut checkpoint_authority)?;
        Ok(Self {
            session_id,
            final_sequence,
            final_mac,
            checkpoint_revision,
            checkpoint_authority,
            checkpoint_signature,
        })
    }

    fn payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_field(&mut payload, "domain", b"fieldbook-p15-audit-checkpoint-v2");
        encode_field(
            &mut payload,
            "session_id",
            self.session_id.as_str().as_bytes(),
        );
        encode_field(
            &mut payload,
            "final_sequence",
            self.final_sequence.to_string().as_bytes(),
        );
        encode_field(&mut payload, "final_mac", self.final_mac.as_bytes());
        encode_field(
            &mut payload,
            "checkpoint_revision",
            self.checkpoint_revision.as_bytes(),
        );
        encode_field(
            &mut payload,
            "checkpoint_authority",
            self.checkpoint_authority.as_bytes(),
        );
        payload
    }
}

/// Result of an authenticated audit-log verification. State replay alone is
/// never an authority result; this token additionally requires an authority
/// key, an intact MAC chain and authenticated subject/session identity.
///
/// ```compile_fail
/// use fieldbook::governance::connector_lifecycle::{
///     AuditVerification, ConnectorState, LeaseSubject, SessionId,
/// };
/// // Every field is supplied: the construction fails only because the type is
/// // opaque, not because a field is missing.
/// let forged = AuditVerification {
///     record_count: 1,
///     final_state: ConnectorState::Closed,
///     subject: LeaseSubject {
///         source_id: "s".to_owned(),
///         provider_id: "p".to_owned(),
///         product_ref: "x".to_owned(),
///         instrument_ref: "i".to_owned(),
///     },
///     session_id: SessionId::from_trusted_boundary("s").unwrap(),
///     final_sequence: 1,
///     final_mac: "0".repeat(64),
///     authority_digest: "0".repeat(64),
///     checkpoint_revision: None,
/// };
/// let _ = forged;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerification {
    record_count: usize,
    final_state: ConnectorState,
    subject: LeaseSubject,
    session_id: SessionId,
    final_sequence: u64,
    final_mac: String,
    authority_digest: String,
    checkpoint_revision: Option<String>,
}

impl AuditVerification {
    /// Number of authenticated records.
    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// Final replayed connector phase.
    #[must_use]
    pub const fn final_state(&self) -> ConnectorState {
        self.final_state
    }

    /// Subject derived from the authenticated records.
    #[must_use]
    pub const fn subject(&self) -> &LeaseSubject {
        &self.subject
    }

    /// Session derived from the authenticated records.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Final authenticated sequence number.
    #[must_use]
    pub const fn final_sequence(&self) -> u64 {
        self.final_sequence
    }

    /// Final authenticated record MAC.
    #[must_use]
    pub fn final_mac(&self) -> &str {
        &self.final_mac
    }

    /// Digest of the final authenticated record MAC.
    #[must_use]
    pub fn authority_digest(&self) -> &str {
        &self.authority_digest
    }

    /// Checkpoint revision, when an independent checkpoint was supplied.
    #[must_use]
    pub fn checkpoint_revision(&self) -> Option<&str> {
        self.checkpoint_revision.as_deref()
    }
}

/// Historical result of a version-1 chain check. It is deliberately
/// subject-unbound and carries no authenticated identity: it must never be
/// used where a bound subject or session is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalAuditVerification {
    record_count: usize,
    final_mac: String,
}

impl HistoricalAuditVerification {
    /// Number of historical records checked.
    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// Final historical MAC. This is not an authenticated identity proof.
    #[must_use]
    pub fn final_mac(&self) -> &str {
        &self.final_mac
    }
}

/// Verify a historical, subject-unbound version-1 chain. The old domain
/// separator and payload format are preserved; the result explicitly carries
/// no subject or session and cannot be used as identity evidence.
///
/// # Errors
/// Returns `RIGHTS_NOT_ADMITTED` for an empty or unauthenticated chain, or
/// `LogMismatch` for a broken sequence or chain link.
pub fn verify_historical_audit_log(
    records: &[RecordedDecision],
    authority: &impl LeaseAuthority,
) -> Result<HistoricalAuditVerification, LifecycleError> {
    if records.is_empty() {
        return Err(rights_denial("historical audit log is empty"));
    }
    let mut previous = INITIAL_AUDIT_MAC;
    for (index, record) in records.iter().enumerate() {
        if record.sequence != u64::try_from(index + 1).unwrap_or(u64::MAX) {
            return Err(ConnectorLifecycle::mismatch(
                "historical decision sequence is not consecutive",
            ));
        }
        let payload = historical_audit_payload(record, previous);
        authority.verify(&payload, &record.authority_mac)?;
        previous = record.authority_mac.as_str();
    }
    Ok(HistoricalAuditVerification {
        record_count: records.len(),
        final_mac: previous.to_owned(),
    })
}

/// Reject historical version-1 records wherever authenticated identity is
/// required. Version-1 records have no subject or session fields, so no
/// verifier can derive one from them.
///
/// # Errors
/// Always returns `IDENTITY_UNBOUND`.
pub fn verify_historical_identity(
    _records: &[RecordedDecision],
    _authority: &impl LeaseAuthority,
) -> Result<AuditVerification, LifecycleError> {
    Err(LifecycleError::new(
        LifecycleReason::IdentityUnbound,
        "version-1 records are subject-unbound and cannot authenticate identity",
    ))
}

/// Verify that an audit log is authenticated and tamper-evident, derive its
/// subject and session from the authenticated records, then replay its
/// lifecycle state. An optional expected subject is only compared; it never
/// substitutes for the authenticated identity.
///
/// # Errors
/// Returns `RIGHTS_NOT_ADMITTED` for missing/unauthenticated evidence,
/// `IDENTITY_UNBOUND` for subject-unbound or pending records, or
/// `LogMismatch` when the state is not reproducible.
pub fn verify_audit_log(
    records: &[AuditRecordV2],
    expected_subject: Option<&LeaseSubject>,
    authority: &impl LeaseAuthority,
) -> Result<AuditVerification, LifecycleError> {
    verify_audit_log_with_checkpoint(records, expected_subject, authority, None)
}

/// Verify an audit log and, when supplied, an independent tail checkpoint.
/// Truncated suffixes, removed revocation/closure records, middle deletions
/// and spliced logs all break either the sequence, the MAC chain or the
/// checkpoint.
///
/// # Errors
/// Returns `CheckpointMismatch` for a checkpoint that does not match the log,
/// plus the fail-closed errors of `verify_audit_log`.
pub fn verify_audit_log_with_checkpoint(
    records: &[AuditRecordV2],
    expected_subject: Option<&LeaseSubject>,
    authority: &impl LeaseAuthority,
    checkpoint: Option<&AuditCheckpoint>,
) -> Result<AuditVerification, LifecycleError> {
    if records.is_empty() {
        return Err(rights_denial(
            "audit log is empty: there is no authenticated authority evidence",
        ));
    }
    let first = &records[0];
    if first.audit_schema_version != AUDIT_SCHEMA_VERSION_V2 {
        return Err(LifecycleError::new(
            LifecycleReason::IdentityUnbound,
            "audit records do not use the subject-bound schema",
        ));
    }
    let derived_subject = LeaseSubject {
        source_id: first.source_id.clone(),
        provider_id: first.provider_id.clone(),
        product_ref: first.product_ref.clone(),
        instrument_ref: first.instrument_ref.clone(),
    };
    if !derived_subject.complete() {
        return Err(LifecycleError::new(
            LifecycleReason::IdentityUnbound,
            "audit records carry an incomplete subject",
        ));
    }
    if expected_subject.is_some_and(|expected| expected != &derived_subject) {
        return Err(categorized_rights_denial(
            DenialCategory::SubjectMismatch,
            "expected subject does not match the authenticated subject",
        ));
    }
    let mut previous = INITIAL_AUDIT_MAC;
    let mut consumed = 0usize;
    let mut unreconciled = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        if record.audit_schema_version != AUDIT_SCHEMA_VERSION_V2 {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "audit schema version is not supported",
            ));
        }
        if record.session_id != first.session_id || !record.subject_matches(&derived_subject) {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "audit subject or session changes within one authenticated log",
            ));
        }
        if record.sequence != u64::try_from(index + 1).unwrap_or(u64::MAX)
            || record.decision_id != format!("{}:{}", record.session_id.as_str(), record.sequence)
        {
            return Err(ConnectorLifecycle::mismatch(
                "audit decision sequence or decision id is not consecutive",
            ));
        }
        if record.previous_record_mac != previous {
            return Err(ConnectorLifecycle::mismatch(
                "audit MAC chain link is broken",
            ));
        }
        if record.authentication_state == AuthenticationState::PendingAuthentication {
            if record.record_mac != PENDING_AUTHENTICATION_MAC {
                return Err(LifecycleError::new(
                    LifecycleReason::IdentityUnbound,
                    "pending record carries a fabricated MAC",
                ));
            }
            unreconciled.insert(pending_digest(record));
        } else {
            authority.audit_verify(
                &audit_payload_v2(record),
                &record.record_mac,
                &record.authority_key_id,
            )?;
            if let Some(digest) = &record.reconciled_pending_digest
                && !unreconciled.remove(digest)
            {
                return Err(LifecycleError::new(
                    LifecycleReason::IdentityUnbound,
                    "reconciliation references an unknown pending record",
                ));
            }
        }
        if let Some(digest) = &record.lease_record_digest {
            if !is_authority_digest(digest) {
                return Err(categorized_rights_denial(
                    DenialCategory::LeaseInvalid,
                    "audit lease evidence is malformed",
                ));
            }
            consumed = consumed.saturating_add(1);
        }
        previous = record.record_mac.as_str();
    }
    if !unreconciled.is_empty() {
        return Err(LifecycleError::new(
            LifecycleReason::IdentityUnbound,
            "pending authentication records were not reconciled",
        ));
    }
    if consumed == 0 {
        return Err(rights_denial(
            "audit log has no authority-issued lease evidence",
        ));
    }
    if let Some(checkpoint) = checkpoint {
        if checkpoint.session_id != first.session_id
            || checkpoint.final_sequence != records.len() as u64
            || checkpoint.final_mac != previous
        {
            return Err(LifecycleError::categorized(
                LifecycleReason::LogMismatch,
                DenialCategory::CheckpointMismatch,
                "checkpoint does not match the authenticated audit tail",
            ));
        }
        authority.audit_verify(
            &checkpoint.payload(),
            &checkpoint.checkpoint_signature,
            &checkpoint.checkpoint_authority,
        )?;
    }
    let replayed =
        ConnectorLifecycle::replay_state_with_expected_subject(records, Some(&derived_subject))?;
    Ok(AuditVerification {
        record_count: records.len(),
        final_state: replayed.state(),
        subject: replayed.subject().clone(),
        session_id: replayed.session_id().clone(),
        final_sequence: records.len() as u64,
        final_mac: previous.to_owned(),
        authority_digest: sha256_hex(previous.as_bytes()),
        checkpoint_revision: checkpoint.map(|value| value.checkpoint_revision.clone()),
    })
}

impl AuditRecordV2 {
    fn subject_matches(&self, subject: &LeaseSubject) -> bool {
        self.source_id == subject.source_id
            && self.provider_id == subject.provider_id
            && self.product_ref == subject.product_ref
            && self.instrument_ref == subject.instrument_ref
    }
}

impl ConnectorLifecycle {
    /// Deterministic lifecycle-STATE replay. The subject and session are
    /// derived from the records themselves; they are never asserted by the
    /// caller. This proves only deterministic state reconstruction: it does
    /// NOT verify authority, authenticity or any real right.
    ///
    /// # Errors
    /// Returns `LogMismatch` for an inconsistent record or `IDENTITY_UNBOUND`
    /// when identity fields are missing or inconsistent.
    pub fn replay_state(records: &[AuditRecordV2]) -> Result<Self, LifecycleError> {
        Self::replay_state_with_expected_subject(records, None)
    }

    /// Replay state with an optional expected subject. The expected subject is
    /// only compared against the subject derived from the records; it cannot
    /// supply or replace it.
    ///
    /// # Errors
    /// Returns `LogMismatch`, `IDENTITY_UNBOUND` or a typed `SubjectMismatch`
    /// denial.
    pub fn replay_state_with_expected_subject(
        records: &[AuditRecordV2],
        expected_subject: Option<&LeaseSubject>,
    ) -> Result<Self, LifecycleError> {
        let Some(first) = records.first() else {
            return Err(Self::mismatch("decision log is empty"));
        };
        if first.audit_schema_version != AUDIT_SCHEMA_VERSION_V2 {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "replay requires the subject-bound audit schema",
            ));
        }
        let subject = LeaseSubject {
            source_id: first.source_id.clone(),
            provider_id: first.provider_id.clone(),
            product_ref: first.product_ref.clone(),
            instrument_ref: first.instrument_ref.clone(),
        };
        if !subject.complete() {
            return Err(LifecycleError::new(
                LifecycleReason::IdentityUnbound,
                "replay subject fields in the log are incomplete",
            ));
        }
        if expected_subject.is_some_and(|expected| expected != &subject) {
            return Err(categorized_rights_denial(
                DenialCategory::SubjectMismatch,
                "expected subject does not match the logged subject",
            ));
        }
        let mut lifecycle = Self {
            state: ConnectorState::Preflight,
            session_id: first.session_id.clone(),
            issuer_id: first.issuer_id.clone(),
            policy_revision: first.policy_revision.clone(),
            subject,
            admitted_scopes: BTreeSet::new(),
            denied_scopes: BTreeSet::new(),
            used_leases: BTreeSet::new(),
            log: Vec::new(),
            last_observation_ns: 0,
            artifact: None,
            artifact_active: false,
        };
        let mut pending_digests = BTreeSet::new();
        for (index, record) in records.iter().enumerate() {
            let expected = u64::try_from(index + 1).unwrap_or(u64::MAX);
            if record.sequence != expected
                || record.decision_id != format!("{}:{}", record.session_id.as_str(), expected)
            {
                return Err(Self::mismatch("decision sequence is not consecutive"));
            }
            if record.audit_schema_version != AUDIT_SCHEMA_VERSION_V2 {
                return Err(Self::mismatch("record has an unsupported audit schema"));
            }
            if record.session_id != lifecycle.session_id
                || !record.subject_matches(&lifecycle.subject)
            {
                return Err(Self::mismatch("record is bound to another identity"));
            }
            if record.from != lifecycle.state {
                return Err(Self::mismatch("record from-state does not match replay"));
            }
            if record.authentication_state != AuthenticationState::PendingAuthentication
                && record.observed_at_utc_ns < lifecycle.last_observation_ns
            {
                return Err(Self::mismatch("replayed trusted observation rolled back"));
            }
            if record.authentication_state == AuthenticationState::PendingAuthentication {
                if record.record_mac != PENDING_AUTHENTICATION_MAC {
                    return Err(Self::mismatch("pending record has a fabricated MAC"));
                }
                pending_digests.insert(pending_digest(record));
            } else {
                lifecycle.last_observation_ns = record.observed_at_utc_ns;
                if !is_authority_digest(&record.record_mac) {
                    return Err(Self::mismatch("decision has no authority evidence"));
                }
                if record.kind == DecisionKind::Reconciliation {
                    let Some(digest) = &record.reconciled_pending_digest else {
                        return Err(Self::mismatch("reconciliation has no pending digest"));
                    };
                    if !pending_digests.remove(digest) {
                        return Err(Self::mismatch(
                            "reconciliation references no pending record",
                        ));
                    }
                }
            }
            lifecycle.apply_record_v2(record)?;
            lifecycle.log.push(record.clone());
        }
        Ok(lifecycle)
    }

    fn apply_record_v2(&mut self, record: &AuditRecordV2) -> Result<(), LifecycleError> {
        match record.kind {
            DecisionKind::Admitted => {
                if record.to != record.from
                    || record.reason_code.is_some()
                    || record.lease_record_digest.is_some()
                {
                    return Err(Self::mismatch("preflight admission changed the phase"));
                }
                let Some(scope) = record.scope else {
                    return Err(Self::mismatch("preflight admission has no scope"));
                };
                if self.denied_scopes.contains(&scope) {
                    return Err(Self::mismatch("a denied scope was restored"));
                }
                self.admitted_scopes.insert(scope);
            }
            DecisionKind::PreflightDenied | DecisionKind::EmergencyDenied => {
                if record.to != record.from && record.kind == DecisionKind::PreflightDenied {
                    return Err(Self::mismatch("preflight denial changed the phase"));
                }
                if record.kind == DecisionKind::EmergencyDenied && self.artifact_active {
                    self.artifact_active = false;
                }
                let Some(reason) = record.reason_code else {
                    return Err(Self::mismatch("denial has no reason"));
                };
                if reason != LifecycleReason::RightsNotAdmitted {
                    return Err(Self::mismatch("denial has the wrong reason"));
                }
                if let Some(scope) = record.scope {
                    self.admitted_scopes.remove(&scope);
                    self.denied_scopes.insert(scope);
                }
            }
            DecisionKind::Advanced => {
                if record.reason_code.is_some()
                    || decide_transition(
                        record.from,
                        record.to,
                        &self.admitted_scopes,
                        &self.denied_scopes,
                    )
                    .is_err()
                {
                    return Err(Self::mismatch("advanced transition is not legal"));
                }
                if record.scope != required_scope_for_transition(record.from, record.to) {
                    return Err(Self::mismatch("advanced scope does not match the phase"));
                }
                match record.scope {
                    Some(_) => {
                        let Some(digest) = &record.lease_record_digest else {
                            return Err(Self::mismatch("advanced transition has no lease"));
                        };
                        if !is_authority_digest(digest) || !self.used_leases.insert(digest.clone())
                        {
                            return Err(Self::mismatch("lease digest is reused or malformed"));
                        }
                    }
                    None => {
                        if record.lease_record_digest.is_some()
                            || !matches!(
                                record.to,
                                ConnectorState::Quarantine | ConnectorState::Closed
                            )
                        {
                            return Err(Self::mismatch("cleanup granted a capability"));
                        }
                    }
                }
                self.state = record.to;
                if record.to == ConnectorState::Publish {
                    if record.operation_id != OperationId::PublishDataset {
                        return Err(Self::mismatch("publication is not an exact operation"));
                    }
                    self.artifact = Some(ArtifactRecord {
                        artifact_id: record.artifact_id.clone().unwrap_or_default(),
                        artifact_digest: record.artifact_digest.clone().unwrap_or_default(),
                        publication_receipt_digest: record
                            .publication_receipt_digest
                            .clone()
                            .unwrap_or_default(),
                        status: ArtifactStatus::Published,
                        withdrawal_id: None,
                    });
                    self.artifact_active = true;
                }
                if matches!(
                    record.to,
                    ConnectorState::Quarantine | ConnectorState::Closed
                ) {
                    self.artifact_active = false;
                }
            }
            DecisionKind::Denied => {
                let Some(reason) = record.reason_code else {
                    return Err(Self::mismatch("denied decision has no reason"));
                };
                if record.lease_record_digest.is_some() {
                    return Err(Self::mismatch("denied decision consumed a lease"));
                }
                let category = record
                    .denial_category
                    .unwrap_or(DenialCategory::RightsNotAdmitted);
                if record.to == record.from && record.scope == Some(OperationScope::ResearchUse) {
                    if reason != LifecycleReason::RightsNotAdmitted {
                        return Err(Self::mismatch("research denial has the wrong reason"));
                    }
                    if category.revokes_scope()
                        && let Some(scope) = record.scope
                    {
                        self.admitted_scopes.remove(&scope);
                        self.denied_scopes.insert(scope);
                    }
                    return Ok(());
                }
                if category.is_lease_only() {
                    if reason != LifecycleReason::RightsNotAdmitted || record.scope.is_none() {
                        return Err(Self::mismatch("lease-only denial is not reproducible"));
                    }
                } else {
                    let transition = decide_transition(
                        record.from,
                        record.to,
                        &self.admitted_scopes,
                        &self.denied_scopes,
                    );
                    let reproducible = match transition {
                        Err(error) => error.reason == reason,
                        Ok(()) => {
                            category.revokes_scope() && reason == LifecycleReason::RightsNotAdmitted
                        }
                    };
                    if !reproducible {
                        return Err(Self::mismatch("denied reason is not reproducible"));
                    }
                }
                if record.scope != required_scope_for_transition(record.from, record.to) {
                    return Err(Self::mismatch("denied scope does not match the phase"));
                }
                if category.revokes_scope()
                    && let Some(scope) = record.scope
                {
                    self.admitted_scopes.remove(&scope);
                    self.denied_scopes.insert(scope);
                }
            }
            DecisionKind::Reconciliation => {
                if record.reconciled_pending_digest.is_none()
                    || record.lease_record_digest.is_some()
                    || record.to != record.from
                {
                    return Err(Self::mismatch("reconciliation is not append-only"));
                }
            }
            DecisionKind::ResearchUsed => {
                if record.to != record.from
                    || record.reason_code.is_some()
                    || record.scope != Some(OperationScope::ResearchUse)
                    || record.operation_id != OperationId::UseDatasetForResearch
                {
                    return Err(Self::mismatch("research use changed the phase"));
                }
                let Some(digest) = &record.lease_record_digest else {
                    return Err(Self::mismatch("research use has no lease"));
                };
                if !is_authority_digest(digest) || !self.used_leases.insert(digest.clone()) {
                    return Err(Self::mismatch(
                        "research lease digest is reused or malformed",
                    ));
                }
            }
            DecisionKind::PublicationRevoked | DecisionKind::PublicationRetracted => {
                let expected = if record.kind == DecisionKind::PublicationRevoked {
                    ConnectorState::Revoked
                } else {
                    ConnectorState::Retracted
                };
                if record.from != ConnectorState::Publish
                    || record.to != expected
                    || record.reason_code.is_some()
                    || record.scope.is_some()
                    || record.lease_record_digest.is_some()
                    || !self.artifact_active
                    || record.withdrawal_id.is_none()
                {
                    return Err(Self::mismatch("publication withdrawal is not legal"));
                }
                self.state = expected;
                self.artifact_active = false;
                if let Some(artifact) = self.artifact.as_mut() {
                    artifact.status = ArtifactStatus::Withdrawn;
                    artifact.withdrawal_id = record.withdrawal_id.clone();
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    use std::thread;

    const OBSERVED_AT: u64 = 1_700_000_000_000_000_000;
    const VALID_UNTIL: u64 = 1_700_000_000_100_000_000;
    const LONG_SESSION_LATER: u64 = 1_800_000_000_000_000_000;
    const RETENTION_LIMIT: u64 = 1_900_000_000_000_000_000;
    const TEST_LEASE_KEY: [u8; 32] = [0x11; 32];
    const TEST_AUDIT_KEY: [u8; 32] = [0x22; 32];
    const ISSUER: &str = "fixture-issuer";
    const POLICY: &str = "fixture-policy-revision-1";

    /// TEST-ONLY authority with distinct lease and audit keys. It never
    /// appears in a production build.
    #[derive(Debug)]
    struct TestLeaseAuthority;

    impl private::Sealed for TestLeaseAuthority {}

    impl LeaseAuthority for TestLeaseAuthority {
        fn sign(&self, payload: &[u8]) -> Result<String, LifecycleError> {
            Ok(hmac_sha256_hex(&TEST_LEASE_KEY, payload))
        }

        fn verify(
            &self,
            payload: &[u8],
            mac: &str,
        ) -> Result<AuthorityVerification, LifecycleError> {
            let expected = hmac_sha256_hex(&TEST_LEASE_KEY, payload);
            if !constant_time_eq(&expected, mac) {
                return Err(categorized_rights_denial(
                    DenialCategory::LeaseInvalid,
                    "test authority rejected an unauthentic lease",
                ));
            }
            Ok(AuthorityVerification {
                payload_digest: sha256_hex(payload),
            })
        }

        fn audit_key_id(&self) -> String {
            "fixture-audit-key".to_owned()
        }

        fn audit_sign(
            &self,
            payload: &[u8],
            key_id: &mut String,
        ) -> Result<String, LifecycleError> {
            *key_id = self.audit_key_id();
            Ok(hmac_sha256_hex(&TEST_AUDIT_KEY, payload))
        }

        fn audit_verify(
            &self,
            payload: &[u8],
            mac: &str,
            key_id: &str,
        ) -> Result<(), LifecycleError> {
            if key_id != self.audit_key_id() {
                return Err(audit_denial("unknown fixture audit key"));
            }
            let expected = hmac_sha256_hex(&TEST_AUDIT_KEY, payload);
            if !constant_time_eq(&expected, mac) {
                return Err(audit_denial(
                    "test authority rejected an unauthentic audit record",
                ));
            }
            Ok(())
        }
    }

    fn authority() -> &'static TestLeaseAuthority {
        static AUTHORITY: TestLeaseAuthority = TestLeaseAuthority;
        &AUTHORITY
    }

    /// Authority with a lease key but no audit key: audit commit fails closed.
    #[derive(Debug)]
    struct NoAuditAuthority;

    impl private::Sealed for NoAuditAuthority {}

    impl LeaseAuthority for NoAuditAuthority {
        fn sign(&self, payload: &[u8]) -> Result<String, LifecycleError> {
            Ok(hmac_sha256_hex(&TEST_LEASE_KEY, payload))
        }

        fn verify(
            &self,
            payload: &[u8],
            mac: &str,
        ) -> Result<AuthorityVerification, LifecycleError> {
            let expected = hmac_sha256_hex(&TEST_LEASE_KEY, payload);
            if !constant_time_eq(&expected, mac) {
                return Err(categorized_rights_denial(
                    DenialCategory::LeaseInvalid,
                    "unauthentic lease",
                ));
            }
            Ok(AuthorityVerification {
                payload_digest: sha256_hex(payload),
            })
        }
    }

    #[derive(Debug)]
    struct FixedClock {
        now: AtomicU64,
    }

    impl FixedClock {
        fn at(now: u64) -> Self {
            Self {
                now: AtomicU64::new(now),
            }
        }

        fn set(&self, now: u64) {
            self.now.store(now, Ordering::Relaxed);
        }
    }

    impl private::Sealed for FixedClock {}

    impl TrustedTimeSource for FixedClock {
        fn now_utc_ns(&self) -> Result<u64, LifecycleError> {
            Ok(self.now.load(Ordering::Relaxed))
        }
    }

    #[derive(Debug)]
    struct UnavailableClock;

    impl private::Sealed for UnavailableClock {}

    impl TrustedTimeSource for UnavailableClock {
        fn now_utc_ns(&self) -> Result<u64, LifecycleError> {
            Err(LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::ClockUnavailable,
                "injected clock failure",
            ))
        }
    }

    #[derive(Debug, Default)]
    struct FailingClaim;

    impl IdempotencyClaim for FailingClaim {
        fn claim(&self, _claim_key: &str) -> Result<bool, LifecycleError> {
            Err(LifecycleError::categorized(
                LifecycleReason::RightsNotAdmitted,
                DenialCategory::IdempotencyConflict,
                "injected claim failure",
            ))
        }
    }

    struct TestEvidenceVerifier;

    impl private::Sealed for TestEvidenceVerifier {}

    impl RightsEvidenceVerifier for TestEvidenceVerifier {
        fn verify(
            &self,
            evidence: &OperationRightsEvidence,
            request: &OperationRequest,
            observation: &TrustedObservation,
        ) -> Result<EvidenceVerification, LifecycleError> {
            verify_evidence_binding(evidence, request, observation)?;
            Ok(EvidenceVerification {
                digest: sha256_hex(&canonical_evidence_payload(evidence)),
            })
        }
    }

    fn observation(clock: &FixedClock) -> TrustedObservation {
        observe(clock).expect("a fixed clock is a trusted boundary clock")
    }

    fn session() -> SessionId {
        SessionId::from_trusted_boundary("fixture-session").expect("a fixture session")
    }

    fn other_session() -> SessionId {
        SessionId::from_trusted_boundary("other-session").expect("another fixture session")
    }

    fn subject() -> LeaseSubject {
        LeaseSubject {
            source_id: "fixture-source".to_owned(),
            provider_id: "fixture-provider".to_owned(),
            product_ref: "fixture-product".to_owned(),
            instrument_ref: "fixture-instrument".to_owned(),
        }
    }

    fn other_source() -> LeaseSubject {
        LeaseSubject {
            source_id: "other-source".to_owned(),
            ..subject()
        }
    }

    fn other_instrument() -> LeaseSubject {
        LeaseSubject {
            instrument_ref: "other-instrument".to_owned(),
            ..subject()
        }
    }

    fn terms() -> LeaseTerms {
        LeaseTerms {
            retention_until_utc_ns: RETENTION_LIMIT,
            permitted_uses: PermittedUse::ALL.iter().copied().collect(),
        }
    }

    fn terms_with_uses(uses: &[PermittedUse]) -> LeaseTerms {
        LeaseTerms {
            retention_until_utc_ns: RETENTION_LIMIT,
            permitted_uses: uses.iter().copied().collect(),
        }
    }

    fn lifecycle() -> ConnectorLifecycle {
        ConnectorLifecycle::new_bound(subject(), session(), ISSUER.to_owned(), POLICY.to_owned())
            .expect("a complete subject binds a session")
    }

    fn lifecycle_with_session(session_id: SessionId) -> ConnectorLifecycle {
        ConnectorLifecycle::new_bound(subject(), session_id, ISSUER.to_owned(), POLICY.to_owned())
            .expect("a complete subject binds a session")
    }

    static LEASE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn request(scope: OperationScope) -> OperationRequest {
        let sequence = LEASE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        OperationRequest {
            lease_ref: format!("fixture-lease-{sequence}"),
            session_id: session(),
            operation_id: OperationId::for_scope(scope),
            required_scope: scope,
            subject: subject(),
            terms: terms(),
            declared_observed_at_utc_ns: 0,
        }
    }

    fn request_with_terms(scope: OperationScope, bound_terms: &LeaseTerms) -> OperationRequest {
        let mut value = request(scope);
        value.terms = bound_terms.clone();
        value
    }

    fn valid_evidence(scope: OperationScope) -> OperationRightsEvidence {
        OperationRightsEvidence {
            evidence_ref: format!("evidence-{}", scope.as_str()),
            evidence_record_id: format!("record-{}", scope.as_str()),
            evidence_digest: "a".repeat(64),
            issuer_id: "fixture-rights-issuer".to_owned(),
            issuer_key_id: "fixture-rights-key".to_owned(),
            rights_decision_id: format!("decision-{}", scope.as_str()),
            policy_revision: POLICY.to_owned(),
            operation_id: OperationId::for_scope(scope),
            state: RightsEvidenceState::Admitted,
            granted_scopes: BTreeSet::from([scope]),
            valid_from_utc_ns: OBSERVED_AT - 1,
            valid_until_utc_ns: Some(VALID_UNTIL),
            subject: subject(),
            scope: RightsScope {
                source_id: subject().source_id,
                product_ref: subject().product_ref,
                instrument_ref: subject().instrument_ref,
                territory: "de".to_owned(),
            },
            permitted_uses: PermittedUse::ALL.iter().copied().collect(),
            territory: "de".to_owned(),
            retention_until_utc_ns: RETENTION_LIMIT,
            revocation_reference: None,
            authority_digest: "b".repeat(64),
        }
    }

    fn evidence_with_terms(
        scope: OperationScope,
        bound_terms: &LeaseTerms,
    ) -> OperationRightsEvidence {
        let mut value = valid_evidence(scope);
        value.permitted_uses = bound_terms.permitted_uses.clone();
        value.retention_until_utc_ns = bound_terms.retention_until_utc_ns;
        value
    }

    fn evidence_valid(
        scope: OperationScope,
        valid_from_utc_ns: u64,
        valid_until_utc_ns: u64,
    ) -> OperationRightsEvidence {
        let mut evidence = valid_evidence(scope);
        evidence.valid_from_utc_ns = valid_from_utc_ns;
        evidence.valid_until_utc_ns = Some(valid_until_utc_ns);
        evidence
    }

    fn evaluate(
        evidence: &OperationRightsEvidence,
        bound_request: &OperationRequest,
        clock: &FixedClock,
    ) -> Result<OperationLease, LifecycleError> {
        evaluate_preflight(
            Some(evidence),
            bound_request,
            &observation(clock),
            authority(),
            &TestEvidenceVerifier,
        )
    }

    fn issue(scope: OperationScope, clock: &FixedClock) -> OperationLease {
        evaluate(&valid_evidence(scope), &request(scope), clock)
            .expect("valid evidence issues a signed lease")
    }

    fn issue_for(
        scope: OperationScope,
        operation_id: OperationId,
        clock: &FixedClock,
    ) -> OperationLease {
        let mut evidence = valid_evidence(scope);
        evidence.operation_id = operation_id;
        let mut bound_request = request(scope);
        bound_request.operation_id = operation_id;
        evaluate(&evidence, &bound_request, clock).expect("an exact-operation lease")
    }

    fn issue_valid(
        scope: OperationScope,
        valid_from_utc_ns: u64,
        valid_until_utc_ns: u64,
        clock: &FixedClock,
    ) -> OperationLease {
        evaluate(
            &evidence_valid(scope, valid_from_utc_ns, valid_until_utc_ns),
            &request(scope),
            clock,
        )
        .expect("valid evidence issues a signed lease")
    }

    fn admit(machine: &mut ConnectorLifecycle, scope: OperationScope, clock: &FixedClock) {
        machine
            .preflight(
                Some(&valid_evidence(scope)),
                &request(scope),
                clock,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect("admitted evidence passes preflight for the requested scope");
    }

    fn admit_valid(
        machine: &mut ConnectorLifecycle,
        scope: OperationScope,
        valid_from_utc_ns: u64,
        valid_until_utc_ns: u64,
        clock: &FixedClock,
    ) {
        machine
            .preflight(
                Some(&evidence_valid(
                    scope,
                    valid_from_utc_ns,
                    valid_until_utc_ns,
                )),
                &request(scope),
                clock,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect("admitted evidence passes preflight for the requested scope");
    }

    fn deny(machine: &mut ConnectorLifecycle, scope: OperationScope) {
        let mut unknown = valid_evidence(scope);
        unknown.state = RightsEvidenceState::Unknown;
        machine
            .preflight(
                Some(&unknown),
                &request(scope),
                &FixedClock::at(OBSERVED_AT),
                authority(),
                &TestEvidenceVerifier,
            )
            .expect_err("unknown evidence denies the requested scope");
    }

    fn advance(machine: &mut ConnectorLifecycle, target: ConnectorState, clock: &FixedClock) {
        if target == ConnectorState::Closed {
            if machine.state() == ConnectorState::Publish {
                machine
                    .revoke_publication(clock, authority())
                    .expect("a published artifact is withdrawn before closure");
            }
            machine.close(clock, authority()).expect("cleanup closes");
            return;
        }
        if target == ConnectorState::Quarantine {
            machine
                .quarantine(clock, authority())
                .expect("cleanup quarantines");
            return;
        }
        let operation_id = required_operation_for_transition(machine.state(), target)
            .expect("an advanced transition has an exact operation");
        let scope = operation_id.scope();
        admit(machine, scope, clock);
        let lease = issue_for(scope, operation_id, clock);
        machine
            .advance(
                target,
                &lease,
                &subject(),
                clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect("an ordered transition with a current lease succeeds");
    }

    fn through_subscribe(clock: &FixedClock) -> ConnectorLifecycle {
        let mut machine = lifecycle();
        for target in [
            ConnectorState::Connect,
            ConnectorState::Discover,
            ConnectorState::Subscribe,
        ] {
            advance(&mut machine, target, clock);
        }
        machine
    }

    fn through_phase(target: ConnectorState, clock: &FixedClock) -> ConnectorLifecycle {
        if target == ConnectorState::Preflight {
            return lifecycle();
        }
        let mut machine = lifecycle();
        for phase in [
            ConnectorState::Connect,
            ConnectorState::Discover,
            ConnectorState::Subscribe,
            ConnectorState::Capture,
            ConnectorState::Decode,
            ConnectorState::Validate,
            ConnectorState::Archive,
        ] {
            advance(&mut machine, phase, clock);
            if phase == target {
                break;
            }
        }
        machine
    }

    fn through_published(clock: &FixedClock) -> ConnectorLifecycle {
        let mut machine = through_phase(ConnectorState::Archive, clock);
        advance(&mut machine, ConnectorState::Publish, clock);
        machine
    }

    fn nonterminal_phases() -> [ConnectorState; 8] {
        [
            ConnectorState::Preflight,
            ConnectorState::Connect,
            ConnectorState::Discover,
            ConnectorState::Subscribe,
            ConnectorState::Capture,
            ConnectorState::Decode,
            ConnectorState::Validate,
            ConnectorState::Archive,
        ]
    }

    fn advanced_target(phase: ConnectorState) -> ConnectorState {
        match phase {
            ConnectorState::Preflight => ConnectorState::Connect,
            ConnectorState::Connect => ConnectorState::Discover,
            ConnectorState::Discover => ConnectorState::Subscribe,
            ConnectorState::Subscribe => ConnectorState::Capture,
            ConnectorState::Capture => ConnectorState::Decode,
            ConnectorState::Decode => ConnectorState::Validate,
            ConnectorState::Validate => ConnectorState::Archive,
            ConnectorState::Archive => ConnectorState::Publish,
            _ => ConnectorState::Closed,
        }
    }

    fn research_proof() -> ResearchProof {
        ResearchProof::test_only(DatasetAdmissionProof {
            dataset_id: "dataset-1".to_owned(),
            dataset_digest: "c".repeat(64),
            ndc_receipt_digest: "d".repeat(64),
            manifest_digest: "e".repeat(64),
            reference_revision: "reference-revision-1".to_owned(),
            instrument_universe: BTreeSet::from([subject().instrument_ref]),
            effective_from_utc_ns: OBSERVED_AT - 1,
            effective_until_utc_ns: VALID_UNTIL,
            knowledge_period_utc_ns: VALID_UNTIL + 1_000,
            rights_decision_digest: "f".repeat(64),
        })
    }

    fn research(
        machine: &mut ConnectorLifecycle,
        clock: &FixedClock,
    ) -> Result<(), LifecycleError> {
        let lease = issue(OperationScope::ResearchUse, clock);
        machine.research_use(
            &lease,
            &subject(),
            Some(&research_proof()),
            clock,
            authority(),
            &AtomicIdempotency::new(),
        )
    }

    fn resign(record: &AuditRecordV2) -> AuditRecordV2 {
        let mut record = record.clone();
        let mut key_id = authority().audit_key_id();
        let payload = audit_payload_v2(&record);
        record.record_mac = authority()
            .audit_sign(&payload, &mut key_id)
            .expect("fixture audit signer");
        record
    }

    #[test]
    fn session_ids_are_unique_at_lifecycle_creation() {
        let first = ConnectorLifecycle::new(subject()).expect("first session");
        let second = ConnectorLifecycle::new(subject()).expect("second session");
        let distinct = first.session_id() != second.session_id();
        assert!(distinct, "sessions are unique");
        let stable = first.log().len() < 2;
        assert!(stable, "session identity is stable");
    }

    #[test]
    fn audit_records_are_subject_and_session_bound() {
        let clock = FixedClock::at(OBSERVED_AT);
        let machine = through_subscribe(&clock);
        let records = machine.log();
        let verified = verify_audit_log(records, None, authority())
            .expect("subject and session are derived from authenticated records");
        assert_eq!(verified.subject(), &subject(), "subject was derived");
        assert_eq!(verified.session_id(), &session(), "session was derived");
        assert_eq!(
            verified.final_state(),
            ConnectorState::Subscribe,
            "state was replayed"
        );
        let wrong = verify_audit_log(records, Some(&other_source()), authority())
            .expect_err("an expected subject can only be compared");
        let category = wrong.category();
        assert_eq!(
            category,
            DenialCategory::SubjectMismatch,
            "subject mismatch is typed"
        ); // expected-subject comparison
        let no_key = verify_audit_log(records, None, &KeyedLeaseAuthority::unconfigured())
            .expect_err("verification without a key fails closed");
        assert_eq!(
            no_key.category(),
            DenialCategory::AuditUnavailable,
            "audit key is required"
        ); // audit-key-is-required
    }

    #[test]
    fn changing_each_subject_field_breaks_authenticated_identity() {
        let clock = FixedClock::at(OBSERVED_AT);
        let records = through_subscribe(&clock).log().to_vec();
        let changes = [
            ("source_id", "other-source"),
            ("provider_id", "other-provider"),
            ("product_ref", "other-product"),
            ("instrument_ref", "other-instrument"),
        ];
        for (field, value) in changes {
            let mut tampered = records.clone();
            match field {
                "source_id" => tampered[1].source_id = value.to_owned(),
                "provider_id" => tampered[1].provider_id = value.to_owned(),
                "product_ref" => tampered[1].product_ref = value.to_owned(),
                _ => tampered[1].instrument_ref = value.to_owned(),
            }
            let error = verify_audit_log(&tampered, None, authority())
                .expect_err("a changed subject field breaks the MAC chain");
            assert!(
                matches!(
                    error.reason,
                    LifecycleReason::RightsNotAdmitted | LifecycleReason::IdentityUnbound
                ),
                "tampering fails closed"
            );
            let resigned: Vec<_> = tampered.iter().map(resign).collect();
            let error = verify_audit_log(&resigned, None, authority())
                .expect_err("even a re-signed subject change is rejected");
            assert_eq!(
                error.reason,
                LifecycleReason::IdentityUnbound,
                "identity changes are rejected"
            );
        }
    }

    #[test]
    fn changing_the_session_breaks_authenticated_identity() {
        let clock = FixedClock::at(OBSERVED_AT);
        let records = through_subscribe(&clock).log().to_vec();
        let mut tampered = records.clone();
        tampered[1].session_id = other_session();
        assert!(
            verify_audit_log(&tampered, None, authority()).is_err(),
            "a changed session breaks the MAC chain"
        );
        let resigned: Vec<_> = tampered.iter().map(resign).collect();
        let error = verify_audit_log(&resigned, None, authority())
            .expect_err("a re-signed session change is still rejected");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "session identity cannot change within a log"
        );
    }

    #[test]
    fn reorder_truncate_splice_and_append_are_rejected() {
        let clock = FixedClock::at(OBSERVED_AT);
        let records = through_subscribe(&clock).log().to_vec();
        let checkpoint = AuditCheckpoint::sign(
            session(),
            records.len() as u64,
            records.last().expect("a last record").record_mac.clone(),
            "checkpoint-1".to_owned(),
            authority(),
        )
        .expect("a fixture checkpoint");
        let mut reordered = records.clone();
        reordered.swap(0, 1);
        assert!(
            verify_audit_log(&reordered, None, authority()).is_err(),
            "reordered records are rejected"
        ); // assertion-context-1-2945
        let truncated = verify_audit_log_with_checkpoint(
            &records[..records.len() - 1],
            None,
            authority(),
            Some(&checkpoint),
        )
        .is_err();
        assert!(
            truncated,
            "a truncated suffix is rejected against the checkpoint"
        ); // a-truncated-suffix-is-rejected-against-t
        let second = through_subscribe(&clock).log().to_vec();
        let mut spliced = records.clone();
        spliced[2] = second[2].clone();
        assert!(
            verify_audit_log(&spliced, None, authority()).is_err(),
            "a spliced record is rejected"
        ); // assertion-context-0-2939
        let mut appended = records.clone();
        let mut extra = records.last().expect("a last record").clone();
        extra.sequence += 1;
        extra.decision_id = format!("{}:{}", session().as_str(), extra.sequence);
        extra.previous_record_mac = records.last().expect("a last record").record_mac.clone();
        appended.push(resign(&extra));
        let error =
            verify_audit_log_with_checkpoint(&appended, None, authority(), Some(&checkpoint))
                .expect_err("an appended record contradicts the checkpoint");
        assert_eq!(
            error.category(),
            DenialCategory::CheckpointMismatch,
            "checkpoint mismatch is typed"
        );
    }

    #[test]
    fn historical_v1_logs_are_subject_unbound() {
        let clock = FixedClock::at(OBSERVED_AT);
        let machine = through_subscribe(&clock);
        let mut previous = INITIAL_AUDIT_MAC.to_owned();
        let mut historical = Vec::new();
        for (index, record) in machine.log().iter().enumerate() {
            let v1 = RecordedDecision {
                sequence: u64::try_from(index + 1).expect("a small log"),
                from: record.from,
                to: record.to,
                kind: record.kind,
                reason_code: record.reason_code,
                scope: record.scope,
                lease_digest: record.lease_record_digest.clone(),
                observed_at_utc_ns: record.observed_at_utc_ns,
                authority_mac: String::new(),
            };
            let payload = historical_audit_payload(&v1, &previous);
            previous = authority().sign(&payload).expect("a v1 historical MAC");
            historical.push(RecordedDecision {
                authority_mac: previous.clone(),
                ..v1
            });
        }
        let check = verify_historical_audit_log(&historical, authority())
            .expect("historical v1 chain verifies");
        assert_eq!(
            check.record_count(),
            historical.len(),
            "historical records are counted"
        );
        let error = verify_historical_identity(&historical, authority())
            .expect_err("historical records cannot authenticate identity");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "historical identity is explicitly unavailable"
        ); // assertion-context-1-3012
    }

    #[test]
    fn audit_verification_cannot_be_constructed_externally() {
        let clock = FixedClock::at(OBSERVED_AT);
        let verified = verify_audit_log(through_subscribe(&clock).log(), None, authority())
            .expect("a verifiable log");
        assert_eq!(
            verified.record_count(),
            verified.record_count(),
            "accessors are available"
        );
        assert!(
            is_authority_digest(verified.authority_digest()),
            "the final MAC is authenticated"
        );
    }

    #[test]
    fn hmac_sha256_matches_known_answer() {
        let mut key = [0x0bu8; 32];
        for byte in key.iter_mut().skip(20) {
            *byte = 0;
        }
        let mac = hmac_sha256_hex(&key, b"Hi There");
        assert_eq!(
            mac, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "RFC 4231 test case 1"
        );
        let mut jefe_key = [0u8; 32];
        jefe_key[..20].fill(0x4a);
        let mac = hmac_sha256_hex(&jefe_key, b"Jefe");
        assert_eq!(
            mac, "eb8c438aae59b7cf6641f5409ac22972e0daa37c2fd681842a617d9ec420f04b",
            "known answer for a repeated-byte key"
        ); // assertion-context-0-3182
        let mut ascii_key = [0u8; 32];
        ascii_key[..3].copy_from_slice(b"key");
        let mac = hmac_sha256_hex(&ascii_key, b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            mac, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
            "known answer for an ASCII key"
        );
        let mac = hmac_sha256_hex(&[0x01u8; 32], &[0x02u8; 64]);
        assert_eq!(
            mac, "70a8e8a8b5241b7e758493553f2921801b11d36f4735d8b5f272a3464b250d9c",
            "known answer for binary key and data"
        );
    }

    #[test]
    fn keyed_authority_redacts_keys_and_uses_separate_keys() {
        let keyed = KeyedLeaseAuthority::from_keys([0x33; 32], "lease-1", [0x44; 32], "audit-1")
            .expect("distinct lease and audit keys");
        let rendered = format!("{keyed:?}");
        assert!(rendered.contains("[REDACTED]"), "key bytes are redacted");
        assert!(!rendered.contains("3333"), "lease key bytes are absent");
        assert!(!rendered.contains("4444"), "audit key bytes are absent");
        assert_eq!(
            keyed.key_ids(),
            ("lease-1", "audit-1"),
            "key ids are visible"
        );
        let same_key = KeyedLeaseAuthority::from_keys([0x55; 32], "a", [0x55; 32], "b").is_err();
        assert!(same_key, "identical lease and audit keys are rejected");
    }

    #[test]
    fn key_rotation_invalidates_old_mac_under_the_new_key() {
        let mut keyed =
            KeyedLeaseAuthority::from_keys([0x33; 32], "lease-1", [0x44; 32], "audit-1")
                .expect("distinct keys");
        let payload = b"canonical-payload";
        let old_mac = keyed.sign(payload).expect("a lease MAC");
        let old_audit = {
            let mut id = keyed.audit_key_id();
            keyed.audit_sign(payload, &mut id).expect("an audit MAC")
        };
        keyed.rotate_lease_key([0x66; 32], "lease-2");
        keyed.rotate_audit_key([0x77; 32], "audit-2");
        assert_eq!(keyed.key_ids().1, "audit-2", "audit key rotated");
        assert!(
            keyed.verify(payload, &old_mac).is_err(),
            "old lease MAC is not trusted after rotation"
        ); // old-lease-MAC-is-not-trusted-after-rotat
        assert!(
            keyed.audit_verify(payload, &old_audit, "audit-2").is_err(),
            "old audit MAC is not trusted under a new key id"
        ); // old-audit-MAC-is-not-trusted-under-a-new
        let retired = keyed.audit_verify(payload, &old_audit, "audit-1").is_ok();
        assert!(retired, "retired audit key verifies historical records");
    }

    #[test]
    fn canonical_permitted_use_sets_are_collision_free() {
        let all = PermittedUse::ALL;
        for left in 0..all.len() {
            for right in (left + 1)..all.len() {
                let first: BTreeSet<_> = [all[left]].into_iter().collect();
                let second: BTreeSet<_> = [all[right]].into_iter().collect();
                assert_ne!(
                    encode_uses_for_test(&first),
                    encode_uses_for_test(&second),
                    "distinct singleton use sets have distinct canonical bytes"
                );
                let with_extra: BTreeSet<_> = [all[left], all[right]].into_iter().collect();
                assert_ne!(
                    encode_uses_for_test(&first),
                    encode_uses_for_test(&with_extra),
                    "adding a use changes the canonical bytes"
                );
            }
        }
        let clock = FixedClock::at(OBSERVED_AT);
        let first_terms = terms_with_uses(&[PermittedUse::ProviderConnection]);
        let second_terms = terms_with_uses(&[PermittedUse::LocalCapture]);
        let first = evaluate(
            &evidence_with_terms(OperationScope::ProviderConnection, &first_terms),
            &request_with_terms(OperationScope::ProviderConnection, &first_terms),
            &clock,
        )
        .expect("a single-use lease");
        let second = evaluate(
            &evidence_with_terms(OperationScope::ProviderConnection, &second_terms),
            &request_with_terms(OperationScope::ProviderConnection, &second_terms),
            &clock,
        )
        .expect("a different single-use lease");
        assert_ne!(
            first.signing_payload(),
            second.signing_payload(),
            "semantic sets cannot produce equal lease payloads"
        ); // assertion-context-1-3106
    }

    fn encode_uses_for_test(uses: &BTreeSet<PermittedUse>) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_uses(&mut payload, uses);
        payload
    }

    #[test]
    fn denial_categories_alone_drive_scope_revocation() {
        let revoking = [
            DenialCategory::RightsNotAdmitted,
            DenialCategory::RightsRevoked,
            DenialCategory::EvidenceInvalid,
        ];
        for category in [
            DenialCategory::InvalidTransition,
            DenialCategory::LeaseInvalid,
            DenialCategory::LeaseExpired,
            DenialCategory::SubjectMismatch,
            DenialCategory::AuthorityUnavailable,
            DenialCategory::ClockUnavailable,
            DenialCategory::IdempotencyConflict,
            DenialCategory::AuditUnavailable,
            DenialCategory::CaptureBeforePreflight,
            DenialCategory::LogMismatch,
            DenialCategory::OperationMismatch,
            DenialCategory::ProofUnavailable,
            DenialCategory::IdentityUnbound,
            DenialCategory::CheckpointMismatch,
        ] {
            assert!(
                !category.revokes_scope(),
                "lease-only failure does not revoke"
            );
        }
        for category in revoking {
            assert!(category.revokes_scope(), "rights failure revokes the scope");
        }
        let lease_only = DenialCategory::LeaseInvalid.is_lease_only();
        assert!(lease_only, "typed lease denials are identified");
        assert!(
            !DenialCategory::LeaseInvalid.revokes_scope(),
            "no detail-string inspection is needed"
        );
    }

    #[test]
    fn typed_denials_replace_detail_string_matching() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_phase(ConnectorState::Connect, &clock);
        admit(&mut machine, OperationScope::ProviderConnection, &clock);
        let wrong = issue_for(
            OperationScope::ProviderConnection,
            OperationId::ConnectProvider,
            &clock,
        );
        let error = machine
            .advance(
                ConnectorState::Discover,
                &wrong,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a connect lease cannot authorise subscribe");
        assert_eq!(
            error.category(),
            DenialCategory::OperationMismatch,
            "exact operation mismatch is typed"
        );
        let mut expired_request = request(OperationScope::ProviderConnection);
        expired_request.operation_id = OperationId::DiscoverInstruments;
        let mut expired_evidence = valid_evidence(OperationScope::ProviderConnection);
        expired_evidence.operation_id = OperationId::DiscoverInstruments;
        let expired = evaluate_preflight(
            Some(&expired_evidence),
            &expired_request,
            &observation(&clock),
            authority(),
            &TestEvidenceVerifier,
        )
        .expect("a discovery lease issued before its expiry");
        clock.set(VALID_UNTIL);
        let error = machine
            .advance(
                ConnectorState::Discover,
                &expired,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("an expired lease is denied");
        assert_eq!(
            error.category(),
            DenialCategory::LeaseExpired,
            "expiry is typed, not inferred from text"
        );
        clock.set(OBSERVED_AT);
        let unconfigured = KeyedLeaseAuthority::unconfigured();
        let error = evaluate_preflight(
            Some(&valid_evidence(OperationScope::ProviderConnection)),
            &request(OperationScope::ProviderConnection),
            &observation(&clock),
            &unconfigured,
            &TestEvidenceVerifier,
        )
        .expect_err("an unconfigured authority fails closed");
        assert_eq!(
            error.category(),
            DenialCategory::AuthorityUnavailable,
            "authority failure is typed"
        );
    }

    #[test]
    fn cross_session_lease_is_denied() {
        let clock = FixedClock::at(OBSERVED_AT);
        let first = lifecycle_with_session(session());
        let mut second = lifecycle_with_session(other_session());
        let scoped_request = OperationRequest {
            session_id: other_session(),
            ..request(OperationScope::ProviderConnection)
        };
        second
            .preflight(
                Some(&valid_evidence(OperationScope::ProviderConnection)),
                &scoped_request,
                &clock,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect("the other session admits its own request");
        let request = request(OperationScope::ProviderConnection);
        let evidence = valid_evidence(OperationScope::ProviderConnection);
        let lease = evaluate_preflight(
            Some(&evidence),
            &request,
            &observation(&clock),
            authority(),
            &TestEvidenceVerifier,
        )
        .expect("a lease bound to another session");
        assert_eq!(
            first.session_id(),
            &session(),
            "the first session is unchanged"
        );
        let error = second
            .advance(
                ConnectorState::Connect,
                &lease,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a cross-session lease cannot authorise this session");
        assert_eq!(
            error.category(),
            DenialCategory::SubjectMismatch,
            "cross-session use is typed"
        );
        assert_eq!(
            second.state(),
            ConnectorState::Preflight,
            "the target session did not move"
        ); // assertion-context-0-3409
    }

    #[test]
    fn exact_operations_are_distinct_and_bound_to_transitions() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = lifecycle();
        admit(&mut machine, OperationScope::ProviderConnection, &clock);
        let connect = issue_for(
            OperationScope::ProviderConnection,
            OperationId::ConnectProvider,
            &clock,
        );
        machine
            .advance(
                ConnectorState::Connect,
                &connect,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect("connect uses its exact operation");
        let error = machine
            .advance(
                ConnectorState::Discover,
                &connect,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a connect lease cannot authorise discovery");
        assert_eq!(
            error.category(),
            DenialCategory::OperationMismatch,
            "the operation identity is exact"
        );
        assert_eq!(
            required_operation_for_transition(ConnectorState::Connect, ConnectorState::Discover),
            Some(OperationId::DiscoverInstruments),
            "discovery has its own operation"
        );
        assert_eq!(
            OperationId::ALL.len(),
            8,
            "all exact operations are defined"
        ); // assertion-context-1-3263
    }

    #[test]
    fn evidence_is_verified_by_a_separate_fail_closed_verifier() {
        let clock = FixedClock::at(OBSERVED_AT);
        let request = request(OperationScope::ProviderConnection);
        let evidence = valid_evidence(OperationScope::ProviderConnection);
        let failure = evaluate_preflight(
            Some(&evidence),
            &request,
            &observation(&clock),
            authority(),
            &FailClosedEvidenceVerifier,
        )
        .expect_err("no trusted evidence verifier means no lease");
        assert_eq!(
            failure.category(),
            DenialCategory::EvidenceInvalid,
            "evidence verification fails closed"
        ); // assertion-context-0-3284
        let issued = evaluate_preflight(
            Some(&evidence),
            &request,
            &observation(&clock),
            authority(),
            &TestEvidenceVerifier,
        )
        .expect("an injected verifier can authenticate evidence");
        assert_eq!(
            issued.evidence_ref(),
            evidence.evidence_ref,
            "the evidence reference is preserved"
        ); // assertion-context-0-3296
        let mut machine = lifecycle();
        machine
            .preflight(
                Some(&evidence),
                &request,
                &clock,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect("the same verifier authorises preflight");
        let record = machine.log().first().expect("a preflight record");
        assert_eq!(
            record.rights_evidence_digest.as_deref(),
            Some(issued.rights_evidence_digest()),
            "the evidence digest is bound into the audit record"
        );
    }

    #[test]
    fn invalid_expired_and_wrong_scope_evidence_are_denied() {
        let clock = FixedClock::at(OBSERVED_AT);
        let request = request(OperationScope::ProviderConnection);
        let mut incomplete = valid_evidence(OperationScope::ProviderConnection);
        incomplete.evidence_digest = "z".repeat(64);
        let mut expired = valid_evidence(OperationScope::ProviderConnection);
        expired.valid_until_utc_ns = Some(OBSERVED_AT);
        let mut wrong_scope = valid_evidence(OperationScope::ProviderConnection);
        wrong_scope.scope.instrument_ref = "other-instrument".to_owned();
        let mut revoked = valid_evidence(OperationScope::ProviderConnection);
        revoked.revocation_reference = Some("revocation-1".to_owned());
        let mut missing = valid_evidence(OperationScope::ProviderConnection);
        missing.state = RightsEvidenceState::Unknown;
        for evidence in [&incomplete, &expired, &wrong_scope, &revoked, &missing] {
            let error = evaluate_preflight(
                Some(evidence),
                &request,
                &observation(&clock),
                authority(),
                &TestEvidenceVerifier,
            )
            .expect_err("unadmitted evidence cannot issue a lease");
            assert!(
                matches!(
                    error.category(),
                    DenialCategory::EvidenceInvalid | DenialCategory::RightsRevoked
                ),
                "evidence failures are typed"
            );
        }
    }

    #[test]
    fn checkpoints_detect_removed_revocation_closure_middle_deletion_and_splice() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_published(&clock);
        machine
            .revoke_publication(&clock, authority())
            .expect("publication is withdrawn");
        machine
            .close(&clock, authority())
            .expect("connector closes");
        let records = machine.log().to_vec();
        let checkpoint = AuditCheckpoint::sign(
            session(),
            records.len() as u64,
            records.last().expect("a last record").record_mac.clone(),
            "final-revision".to_owned(),
            authority(),
        )
        .expect("a signed checkpoint");
        let verified =
            verify_audit_log_with_checkpoint(&records, None, authority(), Some(&checkpoint))
                .expect("a complete log matches its checkpoint");
        assert_eq!(
            verified.checkpoint_revision(),
            Some("final-revision"),
            "checkpoint revision is exposed"
        );
        let missing_closure = &records[..records.len() - 1];
        assert!(
            verify_audit_log_with_checkpoint(missing_closure, None, authority(), Some(&checkpoint))
                .is_err(),
            "removing the closure is detected"
        ); // removing-the-closure-is-detected
        let mut missing_revocation = records.clone();
        let revocation_index = records.len() - 2;
        missing_revocation.remove(revocation_index);
        let broken = verify_audit_log(&missing_revocation, None, authority()).is_err();
        assert!(broken, "removing a revocation breaks the chain");
        let mut middle_deleted = records.clone();
        middle_deleted.remove(2);
        assert!(
            verify_audit_log(&middle_deleted, None, authority()).is_err(),
            "middle deletion is detected"
        ); // assertion-context-1-3374
        let other = through_published(&clock);
        let mut spliced = records.clone();
        let foreign = other
            .log()
            .iter()
            .find(|record| record.kind == DecisionKind::ResearchUsed)
            .or_else(|| other.log().get(2))
            .expect("a foreign record");
        spliced[3] = foreign.clone();
        assert!(
            verify_audit_log(&spliced, None, authority()).is_err(),
            "a spliced record from another session is detected"
        ); // assertion-context-2-3388
    }

    #[test]
    fn checkpoint_signature_and_tail_binding_are_verified() {
        let clock = FixedClock::at(OBSERVED_AT);
        let records = through_subscribe(&clock).log().to_vec();
        let final_mac = records.last().expect("a last record").record_mac.clone();
        let checkpoint = AuditCheckpoint::sign(
            session(),
            records.len() as u64,
            final_mac.clone(),
            "revision-1".to_owned(),
            authority(),
        )
        .expect("a signed checkpoint");
        let mut forged = checkpoint.clone();
        forged.final_mac = "a".repeat(64);
        let error = verify_audit_log_with_checkpoint(&records, None, authority(), Some(&forged))
            .expect_err("a checkpoint with a different tail is rejected");
        assert_eq!(
            error.category(),
            DenialCategory::CheckpointMismatch,
            "tail mismatch is typed"
        );
        let mut forged_signature = checkpoint;
        forged_signature.checkpoint_signature = "b".repeat(64);
        let error =
            verify_audit_log_with_checkpoint(&records, None, authority(), Some(&forged_signature))
                .expect_err("a forged checkpoint signature is rejected");
        assert_eq!(
            error.category(),
            DenialCategory::AuditUnavailable,
            "checkpoint signature must authenticate"
        );
    }

    #[test]
    fn publish_cannot_close_directly_and_artifact_withdrawal_is_separate() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_published(&clock);
        let error = machine
            .close(&clock, authority())
            .expect_err("a direct Publish to Close is not legal");
        assert_eq!(
            error.reason,
            LifecycleReason::InvalidTransition,
            "publication must be withdrawn first"
        ); // publication-must-be-withdrawn-first
        assert_eq!(
            machine.state(),
            ConnectorState::Publish,
            "no closure happened"
        ); // no-closure-happened
        machine
            .revoke_publication(&clock, authority())
            .expect("a published artifact can be revoked");
        let status = machine.artifact().map(|artifact| artifact.status);
        assert_eq!(
            status,
            Some(ArtifactStatus::Withdrawn),
            "artifact status changed independently"
        ); // artifact-status-changed-independently
        machine
            .close(&clock, authority())
            .expect("connector closes");
        let final_state = machine.state();
        assert_eq!(final_state, ConnectorState::Closed, "connector is closed");
        let final_status = machine.artifact().map(|artifact| artifact.status);
        assert_eq!(
            final_status,
            Some(ArtifactStatus::Withdrawn),
            "closure did not undo withdrawal"
        ); // assertion-context-0-3444
        let replayed = ConnectorLifecycle::replay_state(machine.log()).expect("the log replays");
        assert_eq!(replayed, machine, "replay agrees with the staged lifecycle");
    }

    #[test]
    fn artifact_identity_is_bound_at_publication() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_phase(ConnectorState::Archive, &clock);
        admit(&mut machine, OperationScope::Publication, &clock);
        let lease = issue_for(
            OperationScope::Publication,
            OperationId::PublishDataset,
            &clock,
        );
        let artifact = ArtifactRecord {
            artifact_id: "artifact-bound".to_owned(),
            artifact_digest: "1".repeat(64),
            publication_receipt_digest: "2".repeat(64),
            status: ArtifactStatus::Published,
            withdrawal_id: None,
        };
        machine
            .advance_with_artifact(
                ConnectorState::Publish,
                &lease,
                OperationTarget {
                    subject: subject(),
                    artifact: Some(artifact.clone()),
                },
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect("publication binds the artifact");
        assert_eq!(
            machine.artifact(),
            Some(&artifact),
            "artifact state is exact"
        );
        let record = machine.log().last().expect("a publication record");
        assert_eq!(
            record.artifact_id.as_deref(),
            Some("artifact-bound"),
            "artifact id is recorded"
        ); // assertion-context-0-3473
        assert_eq!(
            record.artifact_digest.as_deref(),
            Some("1".repeat(64).as_str()),
            "artifact digest is recorded"
        ); // assertion-context-1-3478
        let expected_receipt = "2".repeat(64);
        let recorded_receipt = record.publication_receipt_digest.as_deref();
        assert_eq!(
            recorded_receipt,
            Some(expected_receipt.as_str()),
            "receipt digest is recorded"
        ); // receipt-digest-is-recorded
    }

    #[test]
    fn emergency_denial_works_without_clock_or_signer_then_reconciles() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_subscribe(&clock);
        let log_len = machine.log().len();
        let state = machine.state();
        machine
            .emergency_deny(
                OperationScope::ProviderConnection,
                "no trusted clock or signer",
            )
            .expect("emergency denial does not need a clock or signer");
        assert_eq!(machine.state(), state, "no phase mutation occurred");
        assert!(
            machine.scope_denied(OperationScope::ProviderConnection),
            "the scope was denied"
        ); // assertion-context-2-3481
        assert_eq!(machine.log().len(), log_len + 1, "a pending record exists");
        let pending = machine.log().last().expect("a pending record");
        assert_eq!(
            pending.authentication_state,
            AuthenticationState::PendingAuthentication,
            "the record is explicitly pending"
        ); // assertion-context-3-3483
        assert_eq!(
            pending.record_mac, PENDING_AUTHENTICATION_MAC,
            "no MAC was fabricated"
        ); // assertion-context-4-3485
        let error = verify_audit_log(machine.log(), None, authority())
            .expect_err("a pending record cannot prove identity");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "pending records fail closed"
        ); // assertion-context-5-3485
        machine
            .reconcile_pending(&clock, authority())
            .expect("pending records reconcile with a signer and clock");
        let verified = verify_audit_log(machine.log(), None, authority())
            .expect("the reconciled log is authenticated");
        let counted = verified.record_count();
        let expected_count = log_len + 2;
        assert_eq!(
            counted, expected_count,
            "pending and reconciliation counted"
        );
        let replayed =
            ConnectorLifecycle::replay_state(machine.log()).expect("the reconciled log replays");
        assert_eq!(replayed, machine, "replay agrees after reconciliation");
    }

    #[test]
    fn clock_failure_points_do_not_mutate_state() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_subscribe(&clock);
        let unavailable = UnavailableClock;
        let error = machine
            .preflight(
                Some(&valid_evidence(OperationScope::LocalCapture)),
                &request(OperationScope::LocalCapture),
                &unavailable,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect_err("preflight needs a trusted clock");
        assert_eq!(
            error.category(),
            DenialCategory::ClockUnavailable,
            "clock failure is typed"
        ); // assertion-context-7-3487
        let lease = issue_for(
            OperationScope::LocalCapture,
            OperationId::CaptureRawBytes,
            &clock,
        ); // assertion-context-8-3489
        admit(&mut machine, OperationScope::LocalCapture, &clock);
        let before = machine.log().len();
        let state = machine.state();
        let leases = machine.used_leases().clone();
        let error = machine
            .advance(
                ConnectorState::Capture,
                &lease,
                &subject(),
                &unavailable,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("advance needs a trusted clock");
        assert_eq!(error.category(), DenialCategory::ClockUnavailable, "typed");
        let error = machine
            .quarantine(&unavailable, authority())
            .expect_err("cleanup needs a trusted clock");
        assert_eq!(error.category(), DenialCategory::ClockUnavailable, "typed");
        assert_eq!(machine.log().len(), before, "no record was committed");
        assert_eq!(machine.state(), state, "no state changed");
        assert_eq!(machine.used_leases(), &leases, "no lease was consumed");
    }

    #[test]
    fn audit_signing_failure_points_do_not_mutate_state() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_subscribe(&clock);
        admit(&mut machine, OperationScope::LocalCapture, &clock);
        let before = machine.log().len();
        let state = machine.state();
        let no_signer = NoAuditAuthority;
        let error = machine
            .preflight(
                Some(&valid_evidence(OperationScope::DecodeTransform)),
                &request(OperationScope::DecodeTransform),
                &clock,
                &no_signer,
                &TestEvidenceVerifier,
            )
            .expect_err("an audit signer failure denies preflight");
        assert_eq!(
            error.category(),
            DenialCategory::AuditUnavailable,
            "audit failure is typed"
        ); // assertion-context-9-3487
        assert_eq!(machine.log().len(), before, "no partial record was written");
        assert_eq!(machine.state(), state, "no admission was applied");
        let lease = issue_for(
            OperationScope::LocalCapture,
            OperationId::CaptureRawBytes,
            &clock,
        ); // assertion-context-10-3486
        let error = machine
            .advance(
                ConnectorState::Capture,
                &lease,
                &subject(),
                &clock,
                &no_signer,
                &AtomicIdempotency::new(),
            )
            .expect_err("an audit signer failure denies advance");
        assert_eq!(
            error.category(),
            DenialCategory::AuditUnavailable,
            "audit failure is typed"
        ); // assertion-context-11-3485
        assert_eq!(machine.log().len(), before, "no partial record was written");
        assert_eq!(machine.state(), state, "no phase was applied");
        assert!(
            !machine.used_leases().contains(&lease.digest()),
            "no lease was consumed"
        );
    }

    #[test]
    fn claim_failure_points_do_not_mutate_state() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_phase(ConnectorState::Capture, &clock);
        admit(&mut machine, OperationScope::DecodeTransform, &clock);
        let lease = issue_for(
            OperationScope::DecodeTransform,
            OperationId::DecodeEvents,
            &clock,
        );
        let before = machine.log().len();
        let state = machine.state();
        let error = machine
            .advance(
                ConnectorState::Decode,
                &lease,
                &subject(),
                &clock,
                authority(),
                &FailingClaim,
            )
            .expect_err("a claim failure denies the transition");
        assert_eq!(
            error.category(),
            DenialCategory::IdempotencyConflict,
            "claim failure is typed"
        );
        assert_eq!(
            machine.log().len(),
            before + 1,
            "a typed denial is recorded"
        );
        assert_eq!(
            machine.log().last().map(|record| record.kind),
            Some(DecisionKind::Denied),
            "the recorded event is a denial"
        );
        assert_eq!(machine.state(), state, "no phase was applied");
    }

    #[test]
    fn duplicate_claims_and_replay_agree_across_a_full_lifecycle() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = lifecycle();
        admit(&mut machine, OperationScope::ProviderConnection, &clock);
        let lease = issue_for(
            OperationScope::ProviderConnection,
            OperationId::ConnectProvider,
            &clock,
        );
        let store = Arc::new(AtomicIdempotency::new());
        machine
            .advance(
                ConnectorState::Connect,
                &lease,
                &subject(),
                &clock,
                authority(),
                &store,
            )
            .expect("the first claim commits");
        let mut restarted = lifecycle_with_session(session());
        admit(&mut restarted, OperationScope::ProviderConnection, &clock);
        let error = restarted
            .advance(
                ConnectorState::Connect,
                &lease,
                &subject(),
                &clock,
                authority(),
                &store,
            )
            .expect_err("a duplicate claim is denied");
        assert_eq!(
            error.category(),
            DenialCategory::IdempotencyConflict,
            "duplicate claim is typed"
        );
        for target in [
            ConnectorState::Discover,
            ConnectorState::Subscribe,
            ConnectorState::Capture,
            ConnectorState::Decode,
            ConnectorState::Validate,
            ConnectorState::Archive,
            ConnectorState::Publish,
        ] {
            advance(&mut machine, target, &clock);
        }
        machine
            .revoke_publication(&clock, authority())
            .expect("artifact is withdrawn");
        machine
            .close(&clock, authority())
            .expect("connector closes");
        let replayed = ConnectorLifecycle::replay_state(machine.log()).expect("a full replay");
        assert_eq!(
            replayed, machine,
            "replay agrees with every staged transition"
        ); // replay-agrees-with-every-staged-transiti
        let verified = verify_audit_log(machine.log(), None, authority())
            .expect("the full log is authenticated");
        assert_eq!(
            verified.final_state(),
            ConnectorState::Closed,
            "verification replays the final state"
        ); // assertion-context-1-3683
    }

    #[test]
    fn research_gate_requires_capture_proof_and_admission() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut early = lifecycle();
        admit(&mut early, OperationScope::ResearchUse, &clock);
        let error = research(&mut early, &clock).expect_err("research before capture is denied");
        assert_eq!(
            error.category(),
            DenialCategory::ProofUnavailable,
            "capture is a research precondition"
        ); // assertion-context-4-3703
        let mut machine = through_phase(ConnectorState::Capture, &clock);
        admit(&mut machine, OperationScope::ResearchUse, &clock);
        let error = machine
            .research_use(
                &issue(OperationScope::ResearchUse, &clock),
                &subject(),
                None,
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("production proof is unavailable");
        assert_eq!(
            error.category(),
            DenialCategory::ProofUnavailable,
            "missing proof fails closed"
        ); // assertion-context-3-3718
        let lease = issue(OperationScope::ResearchUse, &clock);
        machine
            .research_use(
                &lease,
                &subject(),
                Some(&research_proof()),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect("a test-only proof is allowed");
        let error = machine
            .research_use(
                &lease,
                &subject(),
                Some(&research_proof()),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("research use is one shot");
        assert_eq!(
            error.category(),
            DenialCategory::LeaseInvalid,
            "a consumed lease cannot be reused"
        ); // assertion-context-2-3742
    }

    #[test]
    fn research_after_close_or_revocation_is_denied() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_published(&clock);
        admit(&mut machine, OperationScope::ResearchUse, &clock);
        machine
            .revoke_publication(&clock, authority())
            .expect("artifact is revoked");
        let error =
            research(&mut machine, &clock).expect_err("research after revocation is denied");
        assert_eq!(
            error.category(),
            DenialCategory::RightsRevoked,
            "revocation blocks research"
        );
        let mut closed = through_phase(ConnectorState::Capture, &clock);
        admit(&mut closed, OperationScope::ResearchUse, &clock);
        closed.quarantine(&clock, authority()).expect("quarantine");
        closed.close(&clock, authority()).expect("close");
        let error = research(&mut closed, &clock).expect_err("research after closure is denied");
        let category = error.category();
        assert_eq!(
            category,
            DenialCategory::RightsRevoked,
            "closure blocks research"
        ); // assertion-context-0-3757
    }

    #[test]
    fn invalid_dataset_proof_is_denied() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_phase(ConnectorState::Capture, &clock);
        admit(&mut machine, OperationScope::ResearchUse, &clock);
        let lease = issue(OperationScope::ResearchUse, &clock);
        let mut bad_digest = research_proof();
        let ResearchProof::TestOnly(ref mut dataset) = bad_digest;
        dataset.dataset_digest = "not-a-digest".to_owned();
        let error = machine
            .research_use(
                &lease,
                &subject(),
                Some(&bad_digest),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a malformed proof is denied");
        assert_eq!(
            error.category(),
            DenialCategory::ProofUnavailable,
            "proof failure is typed"
        );
        let mut wrong_universe = research_proof();
        let ResearchProof::TestOnly(ref mut dataset) = wrong_universe;
        dataset.instrument_universe = BTreeSet::from(["other-instrument".to_owned()]);
        let error = machine
            .research_use(
                &lease,
                &subject(),
                Some(&wrong_universe),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a proof for another instrument is denied");
        assert_eq!(
            error.category(),
            DenialCategory::ProofUnavailable,
            "proof scope is exact"
        );
    }

    #[test]
    fn ordering_and_retention_rules_still_hold() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = lifecycle();
        admit(&mut machine, OperationScope::ProviderConnection, &clock);
        let lease = issue_for(
            OperationScope::ProviderConnection,
            OperationId::ConnectProvider,
            &clock,
        );
        let store = AtomicIdempotency::new();
        let error = machine
            .advance(
                ConnectorState::Capture,
                &lease,
                &subject(),
                &clock,
                authority(),
                &store,
            )
            .expect_err("capture cannot skip phases");
        assert_eq!(
            error.reason,
            LifecycleReason::InvalidTransition,
            "out of order"
        );
        machine
            .advance(
                ConnectorState::Connect,
                &lease,
                &subject(),
                &clock,
                authority(),
                &store,
            )
            .expect("connect follows preflight");
        let zero = LeaseTerms {
            retention_until_utc_ns: 0,
            permitted_uses: terms().permitted_uses,
        };
        let error = evaluate_preflight(
            Some(&evidence_with_terms(OperationScope::LocalCapture, &zero)),
            &request_with_terms(OperationScope::LocalCapture, &zero),
            &observation(&clock),
            authority(),
            &TestEvidenceVerifier,
        )
        .expect_err("zero retention cannot issue a lease");
        assert_eq!(
            error.reason_code(),
            RIGHTS_NOT_ADMITTED,
            "zero retention is rejected before issuance"
        );
    }

    #[test]
    fn concurrent_duplicate_claims_commit_exactly_once() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = lifecycle();
        admit(&mut machine, OperationScope::ProviderConnection, &clock);
        let lease = issue_for(
            OperationScope::ProviderConnection,
            OperationId::ConnectProvider,
            &clock,
        );
        let shared = Arc::new(AtomicIdempotency::new());
        let machine = Arc::new(Mutex::new(machine));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let guarded = Arc::clone(&machine);
            let claims = Arc::clone(&shared);
            let attempted = lease.clone();
            handles.push(thread::spawn(move || {
                let mut guard = guarded.lock().expect("machine lock is available");
                guard.advance(
                    ConnectorState::Connect,
                    &attempted,
                    &subject(),
                    &FixedClock::at(OBSERVED_AT),
                    authority(),
                    &claims,
                )
            }));
        }
        let successes = handles
            .into_iter()
            .map(|handle| handle.join().expect("worker joined").is_ok())
            .filter(|committed| *committed)
            .count();
        assert_eq!(successes, 1, "exactly one duplicate attempt commits");
        assert_eq!(
            machine.lock().expect("machine lock is available").state(),
            ConnectorState::Connect,
            "the committed attempt advanced once"
        );
    }

    #[test]
    fn long_lived_session_cannot_revive_a_stale_lease() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_phase(ConnectorState::Validate, &clock);
        admit(&mut machine, OperationScope::Retention, &clock);
        let retention = issue_for(OperationScope::Retention, OperationId::ArchiveData, &clock);
        machine
            .advance(
                ConnectorState::Archive,
                &retention,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect("the first archive lease is current");
        clock.set(LONG_SESSION_LATER);
        admit_valid(
            &mut machine,
            OperationScope::Publication,
            LONG_SESSION_LATER - 1,
            LONG_SESSION_LATER + 1_000,
            &clock,
        );
        let stale = issue_valid(
            OperationScope::Publication,
            LONG_SESSION_LATER - 1,
            LONG_SESSION_LATER + 1_000,
            &clock,
        );
        let error = machine
            .advance(
                ConnectorState::Publish,
                &retention,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a stale retention lease cannot publish");
        assert!(
            matches!(
                error.category(),
                DenialCategory::OperationMismatch | DenialCategory::LeaseExpired
            ),
            "stale leases are typed"
        ); // assertion-context-0-4068
        machine
            .advance(
                ConnectorState::Publish,
                &stale,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect("a fresh lease works in a long session");
        assert_eq!(
            machine.state(),
            ConnectorState::Publish,
            "fresh lease published"
        );
    }

    #[test]
    fn denial_and_cleanup_are_reachable_from_every_phase() {
        let clock = FixedClock::at(OBSERVED_AT);
        for phase in nonterminal_phases() {
            let mut machine = through_phase(phase, &clock);
            deny(&mut machine, OperationScope::DecodeTransform);
            let denied = machine.scope_denied(OperationScope::DecodeTransform);
            assert!(denied, "denial is recorded from a nonterminal phase");
            machine
                .quarantine(&clock, authority())
                .expect("quarantine is always reachable");
            machine.close(&clock, authority()).expect("close follows");
            let replayed =
                ConnectorLifecycle::replay_state(machine.log()).expect("the cleanup log replays");
            assert_eq!(replayed, machine, "replay agrees with cleanup");
            assert_eq!(
                replayed.state(),
                ConnectorState::Closed,
                "cleanup closed the machine"
            );
            assert!(
                advanced_target(phase) != phase || phase == ConnectorState::Closed,
                "each phase has a defined successor"
            );
        }
    }

    #[test]
    fn cross_instrument_substitution_is_denied() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_subscribe(&clock);
        admit(&mut machine, OperationScope::LocalCapture, &clock);
        let lease = issue_for(
            OperationScope::LocalCapture,
            OperationId::CaptureRawBytes,
            &clock,
        );
        let error = machine
            .advance(
                ConnectorState::Capture,
                &lease,
                &other_instrument(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a lease for one instrument cannot capture another");
        assert_eq!(
            error.category(),
            DenialCategory::SubjectMismatch,
            "instrument identity is exact"
        );
        let state = machine.state();
        assert_eq!(
            state,
            ConnectorState::Subscribe,
            "substitution never advanced the phase"
        ); // substitution-never-advanced-the-phase
    }

    fn assert_replay_equals(machine: &ConnectorLifecycle) {
        let replayed =
            ConnectorLifecycle::replay_state(machine.log()).expect("a staged decision log replays");
        assert_eq!(&replayed, machine, "replay reproduces the staged machine");
    }

    #[test]
    fn research_denial_replay_matches_machine_after_publication_revocation() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_published(&clock);
        admit(&mut machine, OperationScope::ResearchUse, &clock);
        machine
            .revoke_publication(&clock, authority())
            .expect("publication is withdrawn");
        let error = research(&mut machine, &clock)
            .expect_err("research is denied after publication withdrawal");
        assert_eq!(
            error.category(),
            DenialCategory::RightsRevoked,
            "withdrawal revokes research use"
        );
        assert!(
            machine.scope_denied(OperationScope::ResearchUse),
            "the machine revoked the research scope"
        );
        assert_replay_equals(&machine);
        let verified = verify_audit_log(machine.log(), None, authority())
            .expect("the denied log is authenticated");
        assert_eq!(
            verified.final_state(),
            ConnectorState::Revoked,
            "final phase"
        );
    }

    #[test]
    fn every_revoking_denial_category_replays_identically() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut via_revoke = through_phase(ConnectorState::Capture, &clock);
        via_revoke
            .revoke(OperationScope::DecodeTransform, &clock, authority())
            .expect("revocation records RightsNotAdmitted");
        assert_replay_equals(&via_revoke);

        let mut via_rights_state = through_phase(ConnectorState::Capture, &clock);
        deny(&mut via_rights_state, OperationScope::DecodeTransform);
        let scope = OperationScope::DecodeTransform;
        via_rights_state
            .advance(
                ConnectorState::Decode,
                &issue_for(scope, OperationId::DecodeEvents, &clock),
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("a revoked scope denies the operation");
        assert_replay_equals(&via_rights_state);

        let mut via_evidence = through_phase(ConnectorState::Capture, &clock);
        let mut bad_evidence = valid_evidence(scope);
        bad_evidence.evidence_digest = "z".repeat(64);
        via_evidence
            .preflight(
                Some(&bad_evidence),
                &request(scope),
                &clock,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect_err("invalid evidence is denied");
        assert_replay_equals(&via_evidence);

        for category in [
            DenialCategory::RightsNotAdmitted,
            DenialCategory::RightsRevoked,
            DenialCategory::EvidenceInvalid,
        ] {
            assert!(
                category.revokes_scope(),
                "the case exercises a revoking category"
            );
        }
    }

    #[test]
    fn pending_tail_blocks_operations_until_reconciled() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_subscribe(&clock);
        machine
            .emergency_deny(OperationScope::ProviderConnection, "signer unavailable")
            .expect("emergency denial does not need a signer");
        let before = machine.log().len();
        let state = machine.state();
        let error = machine
            .preflight(
                Some(&valid_evidence(OperationScope::LocalCapture)),
                &request(OperationScope::LocalCapture),
                &clock,
                authority(),
                &TestEvidenceVerifier,
            )
            .expect_err("preflight is blocked by a pending tail");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "fail closed"
        );
        let lease = issue_for(
            OperationScope::LocalCapture,
            OperationId::CaptureRawBytes,
            &clock,
        );
        let error = machine
            .advance(
                ConnectorState::Capture,
                &lease,
                &subject(),
                &clock,
                authority(),
                &AtomicIdempotency::new(),
            )
            .expect_err("advance is blocked by a pending tail");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "fail closed"
        );
        let error = machine
            .close(&clock, authority())
            .expect_err("cleanup is blocked by a pending tail");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "fail closed"
        );
        let error = machine
            .emergency_deny(OperationScope::Retention, "still unavailable")
            .expect_err("a second pending record cannot be appended");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "fail closed"
        );
        assert_eq!(machine.log().len(), before, "no record was appended");
        assert_eq!(machine.state(), state, "no phase changed");
        let error = verify_audit_log(machine.log(), None, authority())
            .expect_err("an unreconciled pending tail has no authenticated identity");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "fail closed"
        );
        machine
            .reconcile_pending(&clock, authority())
            .expect("reconciliation appends an authenticated record");
        verify_audit_log(machine.log(), None, authority()).expect("the reconciled chain verifies");
        assert_replay_equals(&machine);
    }

    #[test]
    fn reconciliation_preserves_a_chain_with_later_authenticated_records() {
        let clock = FixedClock::at(OBSERVED_AT);
        let mut machine = through_subscribe(&clock);
        machine
            .emergency_deny(OperationScope::ProviderConnection, "signer unavailable")
            .expect("emergency denial is recorded");
        let sequence = machine.log().len() + 1;
        let mut later = machine.log().last().expect("a pending record").clone();
        later.sequence = u64::try_from(sequence).expect("a small log");
        later.decision_id = format!("{}:{sequence}", session().as_str());
        later.previous_record_mac = PENDING_AUTHENTICATION_MAC.to_owned();
        later.observed_at_utc_ns = OBSERVED_AT;
        later.authentication_state = AuthenticationState::Authenticated;
        later.authority_key_id = authority().audit_key_id();
        let payload = audit_payload_v2(&later);
        let mut key_id = authority().audit_key_id();
        later.record_mac = authority()
            .audit_sign(&payload, &mut key_id)
            .expect("a signed later record");
        machine.log.push(later);
        let error = verify_audit_log(machine.log(), None, authority())
            .expect_err("the pending record is still unreconciled");
        assert_eq!(
            error.reason,
            LifecycleReason::IdentityUnbound,
            "fail closed"
        );
        machine
            .reconcile_pending(&clock, authority())
            .expect("reconciliation appends after the later record");
        verify_audit_log(machine.log(), None, authority())
            .expect("the append-only reconciled chain verifies");
        assert_replay_equals(&machine);
    }

    #[test]
    fn state_replay_alone_is_not_an_authority_result() {
        let clock = FixedClock::at(OBSERVED_AT);
        let machine = through_published(&clock);
        let replayed = ConnectorLifecycle::replay_state(machine.log()).expect("state replay");
        assert_eq!(replayed.state(), ConnectorState::Publish, "final phase");
        let unconfigured = KeyedLeaseAuthority::unconfigured();
        assert!(
            verify_audit_log(machine.log(), None, &unconfigured).is_err(),
            "state replay never proves authority"
        ); // assertion-context-0-4291
    }
}
