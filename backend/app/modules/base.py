from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

import httpx

if TYPE_CHECKING:
    from ..storage import Storage

from ..config import Settings
from ..models import (
    AuthTier,
    Confidence,
    Finding,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleInfo,
    ModuleResult,
    NormalizedTarget,
)

USER_AGENT = "TraceLens-OSINT/1.0 (Local Authorized Security Research)"


@dataclass
class CollectorContext:
    client: httpx.AsyncClient
    settings: Settings
    storage: Optional[Storage] = None


class BaseCollector(ABC):
    id: str
    name: str
    description: str
    category: FindingCategory
    target_types: list[IdentifierType]
    auth_tier: AuthTier
    default_enabled: bool = True
    env_key: Optional[str] = None
    caution_note: Optional[str] = None

    def is_configured(self, settings: Settings) -> bool:
        if self.auth_tier != AuthTier.FREE_TIER_KEY:
            return True
        return bool(settings.get_key_value(self.env_key))

    def info(self, settings: Settings) -> ModuleInfo:
        return ModuleInfo(
            id=self.id,
            name=self.name,
            description=self.description,
            category=self.category,
            target_types=self.target_types,
            auth_tier=self.auth_tier,
            default_enabled=self.default_enabled,
            env_key=self.env_key,
            configured=self.is_configured(settings),
            caution_note=self.caution_note,
        )

    def make_finding(
        self,
        *,
        status: FindingStatus,
        title: str,
        summary: str,
        category: Optional[FindingCategory] = None,
        confidence: Confidence = Confidence.MEDIUM,
        severity: str = "info",
        evidence: Optional[dict] = None,
        source_url: Optional[str] = None,
        data_classes: Optional[list[str]] = None,
    ) -> Finding:
        return Finding(
            module_id=self.id,
            module_name=self.name,
            category=category or self.category,
            status=status,
            confidence=confidence,
            severity=severity,
            title=title,
            summary=summary,
            evidence=evidence or {},
            source_url=source_url,
            data_classes=data_classes or [],
        )

    def make_result(
        self,
        *,
        status: FindingStatus,
        summary: str,
        findings: Optional[list[Finding]] = None,
        error_message: Optional[str] = None,
        stats: Optional[dict] = None,
    ) -> ModuleResult:
        return ModuleResult(
            module_id=self.id,
            module_name=self.name,
            category=self.category,
            auth_tier=self.auth_tier,
            status=status,
            summary=summary,
            error_message=error_message,
            findings=findings or [],
            stats=stats or {},
        )

    @abstractmethod
    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        raise NotImplementedError
