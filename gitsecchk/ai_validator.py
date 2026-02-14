"""AI-powered validation of secret candidates."""

import json
import os
import re
import sys
import time
from abc import ABC, abstractmethod
from typing import Optional

import anthropic
import openai

from gitsecchk.models import Candidate, Confidence, Finding, Verdict

BATCH_SIZE = 5

# Well-known example/placeholder values that are never real secrets
KNOWN_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AKIAI44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
}

# Substrings in the matched line that indicate example/placeholder values
EXAMPLE_MARKERS = [
    "EXAMPLE", "example.com", "example.org", "example.net",
    "placeholder", "PLACEHOLDER",
    "your-key-here", "your_key_here", "YOUR_KEY",
    "change-me", "changeme", "CHANGEME",
    "insert-key", "INSERT_KEY",
    "xxxx", "XXXX",
    "dummy", "DUMMY",
    "sample", "SAMPLE",
    "<your", "<insert", "<api",
    "ABCDEFghijklmnop", "abcdefghijklmnop",  # Sequential alphabetical patterns
    "1234567890abcdef", "abc123def456",
]

# Path segments indicating test/doc context
TEST_PATH_SEGMENTS = [
    "/tests/", "/test_", "test_", "/docs/", "/examples/",
    "/fixtures/", "/mocks/", "/spec/", "__tests__/",
    "/plans/",
]


def pre_classify(candidate: Candidate) -> Optional[Finding]:
    """Classify obvious test data without calling the AI.

    Returns a Finding if the candidate is clearly test data, None otherwise.
    """
    line = candidate.matched_line

    # Check for known example values
    for known in KNOWN_EXAMPLES:
        if known in line:
            return Finding(
                candidate=candidate,
                verdict=Verdict.TEST_DATA,
                confidence=Confidence.HIGH,
                reasoning=f"Contains well-known example value ({known[:20]}...)",
            )

    # Check for example/placeholder markers in the value
    for marker in EXAMPLE_MARKERS:
        if marker in line:
            return Finding(
                candidate=candidate,
                verdict=Verdict.TEST_DATA,
                confidence=Confidence.HIGH,
                reasoning=f"Contains example/placeholder marker: {marker}",
            )

    # Database URLs with non-real hosts
    if candidate.pattern_name == "Database Connection URL":
        if re.search(r"://[^@]*@(localhost|127\.0\.0\.1|0\.0\.0\.0|db\.example)", line):
            return Finding(
                candidate=candidate,
                verdict=Verdict.TEST_DATA,
                confidence=Confidence.HIGH,
                reasoning="Database URL uses localhost or example domain",
            )

    # Private key headers without actual key content (just the header line)
    if candidate.pattern_name == "Private Key Header":
        has_key_body = any(
            re.search(r"[A-Za-z0-9+/=]{40,}", ctx_line)
            for ctx_line in candidate.context_after
        )
        if not has_key_body:
            return Finding(
                candidate=candidate,
                verdict=Verdict.TEST_DATA,
                confidence=Confidence.HIGH,
                reasoning="Private key header without actual key body (likely a test pattern match)",
            )

    # assert statements are test code
    if line.strip().startswith("assert "):
        return Finding(
            candidate=candidate,
            verdict=Verdict.TEST_DATA,
            confidence=Confidence.HIGH,
            reasoning="Value appears inside an assert statement (test code)",
        )

    return None


def _file_context_hint(file_path: str) -> str:
    """Return a hint about the file's likely purpose based on its path."""
    path_lower = file_path.lower()
    for segment in TEST_PATH_SEGMENTS:
        if segment in path_lower:
            if "/docs/" in path_lower or "/plans/" in path_lower:
                return " [DOCUMENTATION FILE]"
            return " [TEST FILE]"
    return ""


def build_prompt(candidates: list[Candidate]) -> str:
    """Build the AI prompt for a batch of candidates."""
    items = []
    for i, c in enumerate(candidates):
        context = "\n".join(c.context_before + [f">>> {c.matched_line}"] + c.context_after)
        hint = _file_context_hint(c.file_path)
        items.append(
            f"Candidate {i}:\n"
            f"  File: {c.file_path}{hint}\n"
            f"  Line: {c.line_number}\n"
            f"  Pattern: {c.pattern_name}\n"
            f"  Code context:\n{context}\n"
        )
    candidates_text = "\n---\n".join(items)

    return (
        "You are a security analyst reviewing code for leaked secrets.\n"
        "For each candidate below, determine if it is a REAL, PRODUCTION secret "
        "or if it is test data, an example, or a false positive.\n\n"
        "IMPORTANT classification guidelines:\n"
        "- Files marked [TEST FILE] or [DOCUMENTATION FILE] very likely contain "
        "example values, not real secrets. Classify these as test_data unless "
        "the value is clearly a real credential.\n"
        "- Values in assert statements, test functions (test_*), or example code "
        "blocks are test data.\n"
        "- Values with obvious patterns (sequential letters like ABCDEF, repeated "
        "chars, dictionary words like 'hunter2', 'my_secret_123', 's3cret') are "
        "placeholders, not real secrets.\n"
        '- Database URLs with hosts like "db.example.com", "localhost", or '
        '"cluster.mongodb.net" in documentation are examples.\n'
        "- A real secret has high entropy and appears in production code (settings, "
        "config, deployment files), not in tests or docs.\n"
        "- When in doubt for test/doc files, prefer test_data over confirmed_secret.\n\n"
        f"{candidates_text}\n\n"
        "Respond with a JSON array. Each element must have:\n"
        '- "index": the candidate number (integer)\n'
        '- "verdict": one of "confirmed_secret", "likely_secret", "false_positive", "test_data"\n'
        '- "confidence": one of "high", "medium", "low"\n'
        '- "reasoning": a one-line explanation\n\n'
        "Respond ONLY with the JSON array, no other text."
    )


def parse_ai_response(response_text: str, candidates: list[Candidate]) -> list[Finding]:
    """Parse the AI response JSON into Finding objects."""
    text = response_text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        text = "\n".join(lines[1:-1]) if len(lines) > 2 else text

    try:
        results = json.loads(text)
    except json.JSONDecodeError:
        return [
            Finding(
                candidate=c,
                verdict=Verdict.LIKELY_SECRET,
                confidence=Confidence.LOW,
                reasoning="Could not parse AI response — marked as unverified",
            )
            for c in candidates
        ]

    findings: list[Finding] = []
    for item in results:
        idx = item.get("index", 0)
        if idx >= len(candidates):
            continue
        verdict_str = item.get("verdict", "likely_secret")
        confidence_str = item.get("confidence", "low")
        reasoning = item.get("reasoning", "No reasoning provided")

        verdict_map = {
            "confirmed_secret": Verdict.CONFIRMED_SECRET,
            "likely_secret": Verdict.LIKELY_SECRET,
            "false_positive": Verdict.FALSE_POSITIVE,
            "test_data": Verdict.TEST_DATA,
        }
        confidence_map = {
            "high": Confidence.HIGH,
            "medium": Confidence.MEDIUM,
            "low": Confidence.LOW,
        }

        findings.append(Finding(
            candidate=candidates[idx],
            verdict=verdict_map.get(verdict_str, Verdict.LIKELY_SECRET),
            confidence=confidence_map.get(confidence_str, Confidence.LOW),
            reasoning=reasoning,
        ))

    return findings


class BaseValidator(ABC):
    """Abstract base for AI validators."""

    @abstractmethod
    def _call_api(self, prompt: str) -> str:
        """Send prompt to the AI and return the response text."""

    def validate(self, candidates: list[Candidate]) -> list[Finding]:
        """Validate a batch of candidates."""
        prompt = build_prompt(candidates)
        try:
            response = self._call_api(prompt)
        except Exception as exc:
            print(f"Warning: AI API call failed ({exc}), retrying...", file=sys.stderr)
            time.sleep(2)
            try:
                response = self._call_api(prompt)
            except Exception as exc2:
                print(f"Warning: AI API retry failed ({exc2})", file=sys.stderr)
                return [
                    Finding(
                        candidate=c,
                        verdict=Verdict.LIKELY_SECRET,
                        confidence=Confidence.LOW,
                        reasoning=f"AI validation failed — {exc2}",
                    )
                    for c in candidates
                ]
        return parse_ai_response(response, candidates)


class ClaudeValidator(BaseValidator):
    """Validator using Anthropic's Claude API."""

    def __init__(self):
        self.client = anthropic.Anthropic()

    def _call_api(self, prompt: str) -> str:
        message = self.client.messages.create(
            model="claude-sonnet-4-5-20250929",
            max_tokens=4096,
            messages=[{"role": "user", "content": prompt}],
        )
        return message.content[0].text


class OpenAIValidator(BaseValidator):
    """Validator using OpenAI's API."""

    def __init__(self):
        self.client = openai.OpenAI()

    def _call_api(self, prompt: str) -> str:
        response = self.client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4096,
        )
        return response.choices[0].message.content


def get_validator(provider: str) -> BaseValidator:
    """Get the appropriate validator based on provider name."""
    if provider == "claude":
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            print("Error: ANTHROPIC_API_KEY environment variable is not set.")
            print("Set it with: export ANTHROPIC_API_KEY='your-key-here'")
            sys.exit(1)
        return ClaudeValidator()
    elif provider == "openai":
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            print("Error: OPENAI_API_KEY environment variable is not set.")
            print("Set it with: export OPENAI_API_KEY='your-key-here'")
            sys.exit(1)
        return OpenAIValidator()
    else:
        print(f"Error: Unknown provider '{provider}'. Use 'claude' or 'openai'.")
        sys.exit(1)


def validate_candidates(candidates: list[Candidate], provider: str = "claude") -> list[Finding]:
    """Validate all candidates in batches using the specified AI provider.

    Obvious test data is pre-classified locally to save API calls.
    Remaining candidates are sent to the AI in batches.
    """
    all_findings: list[Finding] = []
    needs_ai: list[Candidate] = []

    for c in candidates:
        finding = pre_classify(c)
        if finding:
            all_findings.append(finding)
        else:
            needs_ai.append(c)

    if not needs_ai:
        return all_findings

    validator = get_validator(provider)
    for i in range(0, len(needs_ai), BATCH_SIZE):
        batch = needs_ai[i:i + BATCH_SIZE]
        findings = validator.validate(batch)
        all_findings.extend(findings)

    return all_findings
