"""AI-powered validation of secret candidates."""

import json
import os
import sys
import time
from abc import ABC, abstractmethod

import anthropic
import openai

from gitsecchk.models import Candidate, Confidence, Finding, Verdict

BATCH_SIZE = 5


def build_prompt(candidates: list[Candidate]) -> str:
    """Build the AI prompt for a batch of candidates."""
    items = []
    for i, c in enumerate(candidates):
        context = "\n".join(c.context_before + [f">>> {c.matched_line}"] + c.context_after)
        items.append(
            f"Candidate {i}:\n"
            f"  File: {c.file_path}\n"
            f"  Line: {c.line_number}\n"
            f"  Pattern: {c.pattern_name}\n"
            f"  Code context:\n{context}\n"
        )
    candidates_text = "\n---\n".join(items)

    return (
        "You are a security analyst reviewing code for leaked secrets.\n"
        "For each candidate below, determine if it is a real secret or a false positive.\n\n"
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
    """Validate all candidates in batches using the specified AI provider."""
    validator = get_validator(provider)
    all_findings: list[Finding] = []

    for i in range(0, len(candidates), BATCH_SIZE):
        batch = candidates[i:i + BATCH_SIZE]
        findings = validator.validate(batch)
        all_findings.extend(findings)

    return all_findings
