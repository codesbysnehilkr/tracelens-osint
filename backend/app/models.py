from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class IdentifierType(str, Enum):
    EMAIL = "email"
    PHONE = "phone"


class AuthTier(str, Enum):
    OFFLINE = "offline"
    FREE_KEYLESS = "free_keyless"
    FREE_TIER_KEY = "free_tier_key"


class FindingStatus(str, Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    INFO = "info"
    RATE_LIMITED = "rate_limited"
    NEEDS_API_KEY = "needs_api_key"
    ERROR = "error"
    SKIPPED = "skipped"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingCategory(str, Enum):
    BREACH = "breach"
    INFOSTEALER = "infostealer"
    ACCOUNT = "account"
    PROFILE = "profile"
    IDENTITY = "identity"
    DOMAIN = "domain"
    TELECOM = "telecom"
    REPUTATION = "reputation"
    DORK = "dork"
    COVERAGE = "coverage"


class Finding(BaseModel):
    module_id: str
    module_name: str
    category: FindingCategory
    status: FindingStatus
    confidence: Confidence = Confidence.MEDIUM
    severity: str = "info"  # info | low | medium | high | critical
    title: str
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    source_url: Optional[str] = None
    data_classes: list[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=utc_now_iso)


class ModuleInfo(BaseModel):
    id: str
    name: str
    description: str
    category: FindingCategory
    target_types: list[IdentifierType]
    auth_tier: AuthTier
    default_enabled: bool = True
    env_key: Optional[str] = None
    configured: bool = True
    caution_note: Optional[str] = None


class ModuleResult(BaseModel):
    module_id: str
    module_name: str
    category: FindingCategory
    auth_tier: AuthTier
    status: FindingStatus
    summary: str
    duration_ms: int = 0
    cached: bool = False
    error_message: Optional[str] = None
    findings: list[Finding] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)


class ScoreBreakdownItem(BaseModel):
    label: str
    points: int
    reason: str
    severity: str = "info"


class RemediationItem(BaseModel):
    priority: str  # critical | high | medium | low
    title: str
    detail: str
    action_url: Optional[str] = None


class NormalizedTarget(BaseModel):
    raw_input: str
    target_type: IdentifierType
    normalized: str
    masked: str
    details: dict[str, Any] = Field(default_factory=dict)


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=254)
    target_type: Optional[IdentifierType] = None
    phone_region: Optional[str] = None
    enabled_modules: Optional[list[str]] = None
    authorized_confirmed: bool = False
    use_cache: bool = True


class ScanSummary(BaseModel):
    id: str
    target_raw: str
    target_normalized: str
    target_masked: str
    target_type: IdentifierType
    status: str  # running | completed | cancelled | failed
    exposure_score: int = 0
    risk_level: str = "Minimal"
    breach_count: int = 0
    infostealer_count: int = 0
    account_count: int = 0
    modules_total: int = 0
    modules_completed: int = 0
    duration_ms: int = 0
    created_at: str = Field(default_factory=utc_now_iso)
    completed_at: Optional[str] = None


class GraphNode(BaseModel):
    id: str
    kind: str  # target | name | handle | service | breach | recovery | key | location
    label: str
    confidence: str = "medium"
    meta: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str


class IdentityGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    display_names: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    recovery_hints: list[str] = Field(default_factory=list)
    secondary_handles: list[str] = Field(default_factory=list)


class ErasureDraftRequest(BaseModel):
    scan_id: Optional[str] = None
    service_name: str = Field(..., min_length=1, max_length=120)
    service_domain: Optional[str] = None
    target_identifier: str = Field(..., min_length=3, max_length=254)
    framework: str = Field(default="DPDP_2023", pattern="^(DPDP_2023|GDPR|CCPA)$")
    breach_context: Optional[str] = None
    recipient_email: Optional[str] = None
    requester_name: Optional[str] = None


class ErasureStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(drafted|sent|awaiting_reply|follow_up|removed|rejected)$")
    notes: Optional[str] = None


class ScanRecord(ScanSummary):
    normalized_details: dict[str, Any] = Field(default_factory=dict)
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    remediations: list[RemediationItem] = Field(default_factory=list)
    module_results: list[ModuleResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    identity_graph: IdentityGraph = Field(default_factory=IdentityGraph)
    disclaimer: str = (
        "Authorized OSINT assessment only. Findings reflect publicly observable metadata, "
        "known breach-index disclosures, and indicative registration signals. Rate-limited or "
        "unconfigured sources are reported explicitly and never treated as proof of absence."
    )


class SettingsUpdate(BaseModel):
    emailrep_api_key: Optional[str] = None
    github_token: Optional[str] = None
    veriphone_api_key: Optional[str] = None
    abstract_phone_api_key: Optional[str] = None
    numverify_api_key: Optional[str] = None
    default_phone_region: Optional[str] = None
    module_timeout_seconds: Optional[int] = Field(default=None, ge=5, le=90)
    cache_ttl_minutes: Optional[int] = Field(default=None, ge=0, le=1440)
    holehe_timeout_seconds: Optional[int] = Field(default=None, ge=8, le=180)
    holehe_concurrency: Optional[int] = Field(default=None, ge=1, le=30)
    holehe_delay_ms: Optional[int] = Field(default=None, ge=0, le=5000)
