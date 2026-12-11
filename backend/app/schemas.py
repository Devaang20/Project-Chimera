# Request bodies: validation of incoming JSON

from typing import Literal

from pydantic import BaseModel, Field


class LoginIn(BaseModel):
    username: str
    password: str


class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6)
    role: Literal["admin", "analyst"] = "analyst"


class ControlIn(BaseModel):
    action: Literal["pause", "resume", "extend", "terminate", "note"]
    extend_sec: int | None = Field(default=None, gt=0, le=3600)
    note: str | None = Field(default=None, max_length=2000)


class LabelIn(BaseModel):
    true_label: Literal["MALICIOUS", "BENIGN", "SUSPICIOUS", "INCONCLUSIVE", "CORRECT"]
    notes: str | None = Field(default=None, max_length=2000)


class PolicyIn(BaseModel):
    body: dict
    activate: bool = False


class RuleSourceIn(BaseModel):
    source_dsl: str = Field(min_length=1, max_length=20000)


class RuleCreateIn(RuleSourceIn):
    activate: bool = True


class BacktestIn(RuleSourceIn):
    max_jobs: int = Field(default=100, gt=0, le=1000)


class SafetyLimitsIn(BaseModel):
    max_duration_s: int = Field(gt=0, le=3600)
    max_vcpus: int = Field(gt=0, le=16)
    max_memory_mb: int = Field(gt=0, le=65536)
    max_disk_write_mb: int = Field(gt=0, le=100000)
    max_packets_per_s: int = Field(gt=0, le=1000000)
