# gitsecchk

AI-powered secret scanner for git repositories. Uses regex pattern matching to find potential secrets, then validates with AI (Claude or OpenAI) to reduce false positives.

## Install

```bash
pip install -e .
```

## Usage

```bash
# Scan current directory (uses Claude by default)
export ANTHROPIC_API_KEY='your-key'
gitsecchk .

# Scan a specific path
gitsecchk /path/to/repo

# Use OpenAI instead
export OPENAI_API_KEY='your-key'
gitsecchk . --provider openai

# Show all candidates including false positives
gitsecchk . --verbose

# Skip confirmation for large repos
gitsecchk . --no-confirm
```

## What It Detects

- AWS access keys and secret keys
- GitHub personal access and OAuth tokens
- Slack bot and user tokens
- Stripe live secret keys
- RSA/SSH/PGP private key headers
- Database connection URLs with embedded passwords
- Generic password and API key assignments
- JWT tokens
- GCP API keys
- Azure connection strings

## How It Works

1. **File Walker** — Traverses the directory, skipping binary files, lockfiles, and respecting `.gitignore`
2. **Regex Scanner** — Matches files against 14 curated patterns for known secret formats
3. **AI Validator** — Sends candidates (with code context) to Claude or OpenAI to confirm or reject
4. **Reporter** — Displays results with severity levels, masked secrets, and AI reasoning
