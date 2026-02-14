"""CLI entry point for gitsecchk."""

import os
import sys

import click

from gitsecchk.file_walker import walk_files
from gitsecchk.scanner import scan_files
from gitsecchk.ai_validator import validate_candidates
from gitsecchk.reporter import print_report
from gitsecchk.models import ScanResult


@click.command()
@click.argument("path", default=".")
@click.option("--provider", type=click.Choice(["claude", "openai"]), default="claude",
              help="AI provider for validation (default: claude)")
@click.option("--verbose", "-v", is_flag=True, help="Show all candidates including false positives")
@click.option("--no-confirm", is_flag=True, help="Skip confirmation prompt for large repos")
def main(path: str, provider: str, verbose: bool, no_confirm: bool) -> None:
    """Scan a directory for leaked secrets using AI-powered validation."""
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        click.echo(f"Error: '{path}' is not a valid directory.", err=True)
        sys.exit(2)

    click.echo(f"Scanning {path}...")

    files = walk_files(path)
    if not files:
        click.echo("No scannable files found.")
        sys.exit(0)

    candidates = scan_files(files)

    if not candidates:
        result = ScanResult(files_scanned=len(files), candidates=[], findings=[])
        print_report(result, verbose)
        sys.exit(0)

    if len(candidates) > 100 and not no_confirm:
        estimated_calls = (len(candidates) + 4) // 5
        click.echo(
            f"Found {len(candidates)} candidates. "
            f"This will require ~{estimated_calls} AI API calls."
        )
        if not click.confirm("Continue?"):
            click.echo("Aborted.")
            sys.exit(0)

    click.echo(f"Found {len(candidates)} candidates. Validating with {provider}...")

    findings = validate_candidates(candidates, provider=provider)

    result = ScanResult(
        files_scanned=len(files),
        candidates=candidates,
        findings=findings,
    )
    print_report(result, verbose)

    if result.issue_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
