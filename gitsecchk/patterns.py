"""Curated regex patterns for detecting secrets."""

import re

from gitsecchk.models import SecretPattern, Severity

PATTERNS: list[SecretPattern] = [
    SecretPattern(
        name="AWS Access Key ID",
        regex=re.compile(r"AKIA[0-9A-Z]{16}"),
        severity=Severity.CRITICAL,
        description="AWS access key identifier — grants access to AWS services",
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        regex=re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
        severity=Severity.CRITICAL,
        description="AWS secret key — full access to AWS account resources",
    ),
    SecretPattern(
        name="GCP API Key",
        regex=re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        severity=Severity.HIGH,
        description="Google Cloud Platform API key",
    ),
    SecretPattern(
        name="Azure Connection String",
        regex=re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}"),
        severity=Severity.CRITICAL,
        description="Azure Storage account connection string with embedded key",
    ),
    SecretPattern(
        name="GitHub Personal Access Token",
        regex=re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        severity=Severity.CRITICAL,
        description="GitHub personal access token — grants repo and API access",
    ),
    SecretPattern(
        name="GitHub OAuth Token",
        regex=re.compile(r"gho_[A-Za-z0-9]{20,}"),
        severity=Severity.HIGH,
        description="GitHub OAuth access token",
    ),
    SecretPattern(
        name="Slack Bot Token",
        regex=re.compile(r"xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+"),
        severity=Severity.HIGH,
        description="Slack bot token — can post messages and access workspace data",
    ),
    SecretPattern(
        name="Slack User Token",
        regex=re.compile(r"xoxp-[0-9]+-[0-9]+-[0-9]+-[A-Za-z0-9]+"),
        severity=Severity.HIGH,
        description="Slack user token — acts as a specific user in the workspace",
    ),
    SecretPattern(
        name="Stripe Live Secret Key",
        regex=re.compile(r"sk_live_[A-Za-z0-9]{24,}"),
        severity=Severity.CRITICAL,
        description="Stripe live secret key — can process real payments",
    ),
    SecretPattern(
        name="Private Key Header",
        regex=re.compile(r"-----BEGIN\s+(RSA|EC|DSA|OPENSSH|PGP)\s+PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="Private key file — grants authentication or decryption access",
    ),
    SecretPattern(
        name="Database Connection URL",
        regex=re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:]+:[^\s@]+@[^\s]+"),
        severity=Severity.HIGH,
        description="Database connection string with embedded credentials",
    ),
    SecretPattern(
        name="Generic Password Assignment",
        regex=re.compile(r"""(?i)(?:password|passwd|pwd)\s*=\s*['"][^'"]{4,}['"]"""),
        severity=Severity.MEDIUM,
        description="Password assigned as a string literal in code",
    ),
    SecretPattern(
        name="Generic API Key Assignment",
        regex=re.compile(r"""(?i)(?:api_key|apikey|api_secret|secret_key)\s*=\s*['"][^'"]{8,}['"]"""),
        severity=Severity.MEDIUM,
        description="API key or secret assigned as a string literal in code",
    ),
    SecretPattern(
        name="JWT Token",
        regex=re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        severity=Severity.MEDIUM,
        description="JSON Web Token — may contain session or auth claims",
    ),
    # Hardcoded defaults in env lookups
    SecretPattern(
        name="Django Insecure Secret Key",
        regex=re.compile(r"django-insecure-[^\s'\"]{10,}"),
        severity=Severity.CRITICAL,
        description="Django secret key with insecure default — used for session signing and CSRF",
    ),
    SecretPattern(
        name="Hardcoded Fallback Secret",
        regex=re.compile(r"""(?i)(?:SECRET_KEY|PASSWORD|API_KEY|TOKEN|BEARER)['"]\s*,\s*['"][^\s'"]{6,}['"]"""),
        severity=Severity.HIGH,
        description="Hardcoded fallback value for a secret in environment variable lookup",
    ),
]


def get_patterns() -> list[SecretPattern]:
    """Return the list of all built-in secret detection patterns."""
    return PATTERNS
