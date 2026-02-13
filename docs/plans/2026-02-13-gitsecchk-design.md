# gitsecchk Design Document

## Overview

**gitsecchk** is a Python CLI tool that scans local git repositories for leaked secrets (API keys, credentials, tokens, private keys) using a two-phase approach: regex pre-filtering followed by AI validation to reduce false positives.

- **Language:** Python
- **AI Providers:** Claude API + OpenAI API (user-configurable)
- **Input:** Local directory/repo path
- **Output:** Rich terminal report
- **Scan Scope:** Current working tree only
- **Config:** API keys via environment variables
- **Target Audience:** Personal/team use

## Architecture

### Two-Phase Pipeline

```
CLI args -> file_walker collects files -> scanner finds candidates -> ai_validator confirms/rejects -> reporter displays results
```

### Project Structure

```
gitsecchk/
├── cli.py           # Click-based CLI entry point
├── scanner.py       # Regex pattern matching engine
├── patterns.py      # Curated regex patterns for secret types
├── ai_validator.py  # AI provider abstraction (Claude + OpenAI)
├── reporter.py      # Rich terminal output formatting
├── file_walker.py   # Git-aware file traversal (respects .gitignore)
└── models.py        # Data classes (Candidate, Finding, ScanResult)
```

### Dependencies

- **click** — CLI framework
- **rich** — Terminal output (colors, tables)
- **anthropic** — Claude API SDK
- **openai** — OpenAI API SDK

## Regex Patterns Module

Ships with built-in patterns organized by category:

| Category | Examples |
|----------|----------|
| Cloud Provider Keys | AWS access key (`AKIA...`), GCP API key, Azure connection strings |
| API Tokens | GitHub tokens (`ghp_`, `gho_`), Slack tokens (`xoxb-`, `xoxp-`), Stripe keys (`sk_live_`) |
| Private Keys | RSA/SSH/PGP private key headers (`-----BEGIN .* PRIVATE KEY-----`) |
| Database URLs | Connection strings with embedded passwords (`postgres://user:pass@`, `mongodb+srv://`) |
| Generic Secrets | Variables named `password`, `secret`, `api_key` assigned string literals |
| JWT Tokens | `eyJ...` base64-encoded JWT patterns |

Each pattern has:
- `name`: Human-readable label
- `regex`: Compiled pattern
- `severity`: `critical`, `high`, `medium`, or `low`
- `description`: What it is and why it matters

### File Filtering

Skip: `.git/`, `node_modules/`, `__pycache__/`, lockfiles, binary extensions, files over 1MB. Respects `.gitignore` if in a git repo.

## AI Validator

### Input

Each candidate includes: matched line, ~10 lines surrounding context (5 above, 5 below), file path, and pattern type.

### Batching

Candidates grouped in batches of up to 5 per API call. A repo with 20 candidates makes ~4 API calls.

### AI Response

For each candidate:
- `verdict`: `confirmed_secret` | `likely_secret` | `false_positive` | `test_data`
- `confidence`: `high` | `medium` | `low`
- `reasoning`: One-line explanation

### Provider Abstraction

```
ai_validator.py
├── BaseValidator (abstract)
├── ClaudeValidator (anthropic SDK)
└── OpenAIValidator (openai SDK)
```

Selected via `--provider claude` (default) or `--provider openai`. Reads `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` from environment.

### Filtering

Only `confirmed_secret` and `likely_secret` appear in the final report. `false_positive` and `test_data` dropped unless `--verbose` is passed.

## Reporter

Rich terminal output:
- Summary line: files scanned, candidates found, confirmed issues
- Table grouped by severity (critical first)
- Each finding shows file, line number, type, masked secret, and AI reasoning
- Secrets partially masked (show prefix, mask rest)
- Exit code: `0` = no issues, `1` = issues found

## CLI Interface

```
gitsecchk /path/to/repo
gitsecchk .                          # scan current directory
gitsecchk . --provider openai        # use OpenAI
gitsecchk . --verbose                # show all candidates including false positives
gitsecchk . --no-confirm             # skip cost warning for large repos
```

## Error Handling

- **Missing API key:** Clear error message with the env var name to set. Exit immediately.
- **No candidates found:** Clean "No potential secrets found" message. Exit 0.
- **AI API failures:** Retry once after short delay. If still fails, report candidates as "unverified" with warning.
- **Large repos (100+ candidates):** Warn about estimated API calls before proceeding. `--no-confirm` to skip.
- **Binary/large files:** Skip silently (log in verbose mode).
- **Non-git directories:** Works on any directory. Only uses .gitignore if it's a git repo.
