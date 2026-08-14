"""Core data models for the AutoQA + SecOps Agent system."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from .enums import FindingCategory, Severity, TaskStatus, TargetType


@dataclass
class TargetInput:
    target_type: TargetType
    value: str  # URL, repo path, or API doc URL
    config: dict = field(default_factory=dict)


@dataclass
class Session:
    session_id: str
    target: TargetInput
    created_at: datetime
    status: TaskStatus
    strategy: Optional["TestStrategy"] = None
    report: Optional["TestReport"] = None


@dataclass
class TestStrategy:
    session_id: str
    agent_tasks: list["AgentTask"]
    priority_areas: list[str]  # from Test Memory
    created_at: datetime


@dataclass
class AgentTask:
    task_id: str
    agent_type: str  # "ui", "api", "security", "analyzer", "autofix"
    action: str  # e.g., "crawl", "execute_journey", "run_sqli_tests"
    params: dict
    status: TaskStatus
    retry_count: int = 0
    max_retries: int = 3
    priority: int = 0


@dataclass
class PageInfo:
    url: str
    title: str
    dom_snapshot: str
    links: list[str]
    forms: list[dict]
    status_code: int


@dataclass
class SiteMap:
    pages: list[PageInfo]
    navigation_graph: dict[str, list[str]]  # url -> [linked_urls]


@dataclass
class UserJourney:
    journey_id: str
    name: str
    steps: list[dict]  # [{action, selector, value, description}]
    functional_area: str


@dataclass
class Endpoint:
    url: str
    method: str
    parameters: list[dict]
    response_schema: Optional[dict] = None
    requires_auth: bool = False
    source: str = "intercepted"  # "intercepted" or "openapi"


@dataclass
class EndpointCatalog:
    endpoints: list[Endpoint]
    deduplicated: bool = False


@dataclass
class Finding:
    finding_id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    evidence: dict  # screenshots, logs, request/response
    source_agent: str
    affected_component: str
    cluster_id: Optional[str] = None


@dataclass
class TestReport:
    session_id: str
    findings: list[Finding]
    summary: dict  # counts by severity, agent, category
    generated_at: datetime

    def serialize(self) -> str:
        """Serialize the TestReport to a JSON string."""
        return json.dumps(self._to_dict())

    def _to_dict(self) -> dict:
        """Convert the TestReport to a dictionary."""
        return {
            "session_id": self.session_id,
            "findings": [self._finding_to_dict(f) for f in self.findings],
            "summary": self.summary,
            "generated_at": self.generated_at.isoformat(),
        }

    @staticmethod
    def _finding_to_dict(finding: Finding) -> dict:
        """Convert a Finding to a dictionary."""
        return {
            "finding_id": finding.finding_id,
            "category": finding.category.value,
            "severity": finding.severity.value,
            "title": finding.title,
            "description": finding.description,
            "evidence": finding.evidence,
            "source_agent": finding.source_agent,
            "affected_component": finding.affected_component,
            "cluster_id": finding.cluster_id,
        }

    @classmethod
    def deserialize(cls, json_str: str) -> "TestReport":
        """Deserialize a JSON string into a TestReport."""
        data = json.loads(json_str)
        findings = [
            Finding(
                finding_id=f["finding_id"],
                category=FindingCategory(f["category"]),
                severity=Severity(f["severity"]),
                title=f["title"],
                description=f["description"],
                evidence=f["evidence"],
                source_agent=f["source_agent"],
                affected_component=f["affected_component"],
                cluster_id=f.get("cluster_id"),
            )
            for f in data["findings"]
        ]
        return cls(
            session_id=data["session_id"],
            findings=findings,
            summary=data["summary"],
            generated_at=datetime.fromisoformat(data["generated_at"]),
        )


@dataclass
class FixSuggestion:
    finding_id: str
    file_path: str
    original_code: str
    fixed_code: str
    explanation: str
    regression_test: str
    validation_passed: bool = False


@dataclass
class PullRequest:
    branch_name: str
    title: str
    description: str
    fix: FixSuggestion
    url: Optional[str] = None
