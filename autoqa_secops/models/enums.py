"""Enums for the AutoQA + SecOps Agent system."""

from enum import Enum


class TargetType(Enum):
    URL = "url"
    REPOSITORY = "repository"
    API_DOCS = "api_docs"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    RETRYING = "retrying"


class FindingCategory(Enum):
    UI_DEFECT = "ui_defect"
    CONSOLE_ERROR = "console_error"
    API_SERVER_ERROR = "api_server_error"
    API_DATA_LEAK = "api_data_leak"
    AUTH_FAILURE = "auth_failure"
    SQLI = "sqli"
    XSS = "xss"
    CSRF = "csrf"
    BROKEN_AUTH = "broken_auth"
    MISSING_HEADER = "missing_header"
    INSECURE_COOKIE = "insecure_cookie"
    VULNERABLE_DEPENDENCY = "vulnerable_dependency"
