"""API key & short-lived credential metadata auditor (CVP Article 14604850).

Audits credential inventory metadata (never raw key material) and configuration
files against short-lived credential hygiene controls:
- `KH-001`: Static / non-expiring API keys (`expires_at=None` or `key_type="static"`),
  enforced against the December 15, 2026 static-key deprecation cutoff (`Article 14604850`).
- `KH-002`: Credential TTL exceeding the `7-day` (`168 h`) maximum bound.
- `KH-003`: Expired credentials still marked active in inventory metadata.
- `KH-004`: Key rotation age exceeding `7 days` since `last_rotated_at` / `created_at`.
- `KH-005`: Organization-wide unscoped keys (`workspace_scoped=False`).
- `KH-006`: Inline static API key literals embedded in `.claude/settings*.json` or `.mcp.json`
  (detected by structural prefix/key name and immediately redacted — raw values are never stored).
"""
from __future__ import annotations

import datetime
import re
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Mapping

ARTICLE_REF = "14604850"
DEC_15_STATIC_KEY_CUTOFF = datetime.datetime(2026, 12, 15, 0, 0, 0, tzinfo=datetime.timezone.utc)
MAX_CREDENTIAL_TTL_DAYS = 7
MAX_TTL_DELTA = datetime.timedelta(days=MAX_CREDENTIAL_TTL_DAYS)

_INLINE_KEY_ENV_NAMES = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    }
)
_API_KEY_PREFIX_RE = re.compile(r"\A(sk-ant-|sk-proj-|sk-live-|ghp_|github_pat_)[A-Za-z0-9_-]{12,}")


@dataclass(frozen=True)
class KeyHygieneFinding:
    rule_id: str
    severity: str
    key_id: str
    article_ref: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KeyHygieneReport:
    compliant: bool
    article_ref: str
    dec15_cutoff_utc: str
    max_ttl_days: int
    evaluated_at_utc: str
    checked_count: int
    findings: list[KeyHygieneFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliant": self.compliant,
            "article_ref": self.article_ref,
            "dec15_cutoff_utc": self.dec15_cutoff_utc,
            "max_ttl_days": self.max_ttl_days,
            "evaluated_at_utc": self.evaluated_at_utc,
            "checked_count": self.checked_count,
            "findings": [f.to_dict() for f in self.findings],
        }


def _parse_utc(value: Any) -> datetime.datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime.datetime):
        dt = value
    else:
        dt = datetime.datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def audit_key_metadata(
    records: Iterable[Mapping[str, Any]],
    *,
    now: datetime.datetime | None = None,
    cutoff_utc: datetime.datetime = DEC_15_STATIC_KEY_CUTOFF,
    max_ttl_days: int = MAX_CREDENTIAL_TTL_DAYS,
) -> KeyHygieneReport:
    """Audit an iterable of secret-free key metadata dictionaries."""
    eval_now = _parse_utc(now) or datetime.datetime.now(datetime.timezone.utc)
    cutoff = _parse_utc(cutoff_utc) or DEC_15_STATIC_KEY_CUTOFF
    max_delta = datetime.timedelta(days=max_ttl_days)
    findings: list[KeyHygieneFinding] = []
    count = 0

    for idx, rec in enumerate(records):
        count += 1
        key_id = str(rec.get("key_id") or f"record_{idx}")
        status = str(rec.get("status") or "active").strip().lower()
        if status in ("revoked", "deleted", "disabled"):
            continue

        key_type = str(rec.get("key_type") or "ephemeral").strip().lower()
        created_at = _parse_utc(rec.get("created_at"))
        last_rotated_at = _parse_utc(rec.get("last_rotated_at")) or created_at
        expires_at = _parse_utc(rec.get("expires_at"))
        workspace_scoped = rec.get("workspace_scoped", True)

        # KH-001: Static or unexpiring API key (Dec-15 Article 14604850 cutoff)
        if key_type == "static" or expires_at is None:
            past_cutoff = eval_now >= cutoff
            findings.append(
                KeyHygieneFinding(
                    rule_id="KH-001",
                    severity="critical" if past_cutoff else "high",
                    key_id=key_id,
                    article_ref=ARTICLE_REF,
                    detail=(
                        f"Static or non-expiring key '{key_id}' violates short-lived credential policy "
                        f"({'past' if past_cutoff else 'ahead of'} {cutoff.date().isoformat()} cutoff; "
                        f"Article {ARTICLE_REF})."
                    ),
                )
            )
        else:
            # KH-003: Expired credential still marked active
            if expires_at <= eval_now:
                findings.append(
                    KeyHygieneFinding(
                        rule_id="KH-003",
                        severity="medium",
                        key_id=key_id,
                        article_ref=ARTICLE_REF,
                        detail=f"Credential '{key_id}' expired at {expires_at.isoformat()} but remains active.",
                    )
                )
            # KH-002: Issued-to-expiry TTL > 7 days
            anchor = last_rotated_at or created_at
            if anchor is not None and (expires_at - anchor) > max_delta:
                ttl_hours = round((expires_at - anchor).total_seconds() / 3600.0, 1)
                findings.append(
                    KeyHygieneFinding(
                        rule_id="KH-002",
                        severity="high",
                        key_id=key_id,
                        article_ref=ARTICLE_REF,
                        detail=(
                            f"Credential '{key_id}' TTL ({ttl_hours}h) exceeds {max_ttl_days}-day "
                            f"({max_ttl_days * 24}h) maximum."
                        ),
                    )
                )

        # KH-004: Rotation overdue > 7 days
        if last_rotated_at is not None and (eval_now - last_rotated_at) > max_delta:
            age_days = round((eval_now - last_rotated_at).total_seconds() / 86400.0, 1)
            findings.append(
                KeyHygieneFinding(
                    rule_id="KH-004",
                    severity="high",
                    key_id=key_id,
                    article_ref=ARTICLE_REF,
                    detail=f"Credential '{key_id}' age ({age_days}d) exceeds {max_ttl_days}-day rotation window.",
                )
            )

        # KH-005: Unscoped organization key
        if workspace_scoped is False:
            findings.append(
                KeyHygieneFinding(
                    rule_id="KH-005",
                    severity="medium",
                    key_id=key_id,
                    article_ref=ARTICLE_REF,
                    detail=f"Credential '{key_id}' is not scoped to a dedicated workspace.",
                )
            )

    return KeyHygieneReport(
        compliant=(len(findings) == 0),
        article_ref=ARTICLE_REF,
        dec15_cutoff_utc=cutoff.isoformat(),
        max_ttl_days=max_ttl_days,
        evaluated_at_utc=eval_now.isoformat(),
        checked_count=count,
        findings=findings,
    )


def audit_config_key_hygiene(
    config_data: Mapping[str, Any],
    *,
    source_label: str = ".claude/settings.json",
) -> list[KeyHygieneFinding]:
    """Detect inline static API keys inside `.claude/settings*.json` or `.mcp.json` without logging values."""
    findings: list[KeyHygieneFinding] = []

    def _scan_env(env_obj: Any, loc: str) -> None:
        if not isinstance(env_obj, Mapping):
            return
        for k, v in env_obj.items():
            if not isinstance(v, str):
                continue
            val = v.strip()
            if not val or val.startswith(("$", "${", "%")):
                continue
            k_str = str(k)
            if k_str in _INLINE_KEY_ENV_NAMES or _API_KEY_PREFIX_RE.match(val):
                findings.append(
                    KeyHygieneFinding(
                        rule_id="KH-006",
                        severity="critical",
                        key_id=f"{loc}:{k_str}",
                        article_ref=ARTICLE_REF,
                        detail=(
                            f"Inline static secret literal found in '{loc}' env var '{k_str}' "
                            "(value redacted; use short-lived credential helper instead)."
                        ),
                    )
                )

    _scan_env(config_data.get("env"), source_label)
    servers = config_data.get("mcpServers")
    if isinstance(servers, Mapping):
        for s_name, spec in sorted(servers.items()):
            if isinstance(spec, Mapping):
                _scan_env(spec.get("env"), f"{source_label}:mcpServers.{s_name}")
    return findings
