from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, EmailStr, Field, HttpUrl, field_validator


# --- Auth ---
class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    organization: Optional[str] = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class UserPreferences(BaseModel):
    auto_ai_summary: bool = True
    email_alerts: bool = False
    default_scan_mode: Literal["passive", "standard", "openapi"] = "standard"
    zap_enabled: bool = False


class UpdateSettingsRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    organization: Optional[str] = Field(default=None, max_length=120)
    preferences: Optional[UserPreferences] = None


# --- API Management ---
HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
AuthType = Literal["none", "bearer", "api_key", "basic"]


class AuthConfigInput(BaseModel):
    type: AuthType = "none"
    header_name: Optional[str] = Field(default="Authorization", max_length=80)
    secret_value: Optional[str] = Field(default=None, max_length=4096)


class ApiCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    url: HttpUrl
    method: HttpMethod = "GET"
    description: Optional[str] = Field(default="", max_length=600)
    environment: Literal["development", "staging", "production", "sandbox"] = "staging"
    auth: AuthConfigInput = Field(default_factory=AuthConfigInput)
    authorized_target: bool = Field(
        default=False,
        description="User confirms explicit authorization to run non-destructive security checks on this target.",
    )
    tags: List[str] = Field(default_factory=list, max_length=10)

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, v: List[str]) -> List[str]:
        return [t.strip()[:32] for t in v if t.strip()]


class ApiUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    url: Optional[HttpUrl] = None
    method: Optional[HttpMethod] = None
    description: Optional[str] = Field(default=None, max_length=600)
    environment: Optional[Literal["development", "staging", "production", "sandbox"]] = None
    auth: Optional[AuthConfigInput] = None
    authorized_target: Optional[bool] = None
    tags: Optional[List[str]] = None


# --- Scanning ---
CHECK_KEYS = [
    "sqli",
    "xss",
    "bola",
    "auth",
    "access_control",
    "misconfig",
    "rate_limit",
    "jwt",
]


class ScanCreateRequest(BaseModel):
    api_id: str
    authorized_confirmed: bool = Field(
        ...,
        description="Explicit confirmation that scanning this target is authorized.",
    )
    use_zap: bool = False
    checks: List[str] = Field(default_factory=lambda: list(CHECK_KEYS))
    sample_jwt: Optional[str] = Field(
        default=None,
        max_length=4096,
        description="Optional non-production JWT token to inspect locally for structural weaknesses.",
    )

    @field_validator("checks")
    @classmethod
    def filter_checks(cls, v: List[str]) -> List[str]:
        valid = [c for c in v if c in CHECK_KEYS]
        return valid or list(CHECK_KEYS)


# --- Vulnerabilities ---
class VulnerabilityStatusUpdate(BaseModel):
    status: Literal["open", "in_review", "resolved", "accepted_risk"]
    notes: Optional[str] = Field(default=None, max_length=1000)


# --- AI Analysis ---
class AiAnalyzeVulnerabilityRequest(BaseModel):
    vulnerability_id: str


class AiAnalyzeScanRequest(BaseModel):
    scan_id: str


class AiChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=4000)


class AiChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    scan_id: Optional[str] = None
    vulnerability_id: Optional[str] = None
    history: List[AiChatMessage] = Field(default_factory=list, max_length=20)


# --- Reports ---
class ReportGenerateRequest(BaseModel):
    scan_id: str
    title: Optional[str] = Field(default=None, max_length=160)
    include_ai_summary: bool = True
