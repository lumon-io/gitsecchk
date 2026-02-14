"""Rich terminal report formatting for gitsecchk."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from gitsecchk.models import Confidence, Finding, ScanResult, Severity, Verdict, is_actionable

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "dim",
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def mask_secret(value: str) -> str:
    """Partially mask a secret value, showing only a prefix."""
    if len(value) <= 4:
        return "*" * len(value) if len(value) > 0 else "***"
    visible = min(4, len(value) // 3)
    return value[:visible] + "*" * (len(value) - visible)


def format_report(result: ScanResult, verbose: bool = False) -> str:
    """Format the scan result as a rich terminal report string."""
    if not result.candidates:
        return (
            f"Scanned {result.files_scanned} files.\n"
            f"No potential secrets found. Clean!"
        )

    issues = [f for f in result.findings if is_actionable(f)]
    unverified = [
        f for f in result.findings
        if f.verdict == Verdict.LIKELY_SECRET and f.confidence == Confidence.LOW
    ]
    non_issues = [
        f for f in result.findings
        if not is_actionable(f) and f not in unverified
    ]

    lines: list[str] = []

    lines.append(
        f"Scanned {result.files_scanned} files, "
        f"found {len(result.candidates)} candidates, "
        f"{len(issues)} confirmed issues"
    )
    lines.append("")

    if not issues and not unverified and not verbose:
        lines.append(
            f"0 confirmed issues. "
            f"{len(non_issues)} candidates were classified as false positives or test data."
        )
        return "\n".join(lines)

    issues.sort(key=lambda f: SEVERITY_ORDER.index(f.candidate.severity))

    for finding in issues:
        c = finding.candidate
        severity = c.severity.name
        lines.append(f"{severity}: {c.file_path}:{c.line_number}")
        lines.append(f"  Type: {c.pattern_name}")
        lines.append(f"  Match: {mask_secret(c.matched_line)}")
        lines.append(f"  AI reasoning: {finding.reasoning}")
        lines.append(f"  Confidence: {finding.confidence.value}")
        lines.append("")

    if unverified:
        lines.append(f"--- {len(unverified)} Unverified (AI validation failed) ---")
        lines.append("")
        for finding in unverified:
            c = finding.candidate
            lines.append(f"UNVERIFIED: {c.file_path}:{c.line_number}")
            lines.append(f"  Type: {c.pattern_name}")
            lines.append(f"  Match: {mask_secret(c.matched_line)}")
            lines.append(f"  Reason: {finding.reasoning}")
            lines.append("")

    if verbose and non_issues:
        lines.append("--- False Positives / Test Data ---")
        lines.append("")
        for finding in non_issues:
            c = finding.candidate
            lines.append(f"FALSE_POSITIVE: {c.file_path}:{c.line_number}")
            lines.append(f"  Type: {c.pattern_name}")
            lines.append(f"  AI reasoning: {finding.reasoning}")
            lines.append("")

    return "\n".join(lines)


def print_report(result: ScanResult, verbose: bool = False) -> None:
    """Print the formatted report to the terminal using Rich."""
    console = Console()
    report_text = format_report(result, verbose)

    if not result.candidates:
        console.print(f"\n[green]{report_text}[/green]")
        return

    issues = [f for f in result.findings if is_actionable(f)]
    unverified = [
        f for f in result.findings
        if f.verdict == Verdict.LIKELY_SECRET and f.confidence == Confidence.LOW
    ]

    issue_count = len(issues)
    color = "red" if issue_count > 0 else "green"
    console.print(
        f"\nScanned [bold]{result.files_scanned}[/bold] files, "
        f"found [bold]{len(result.candidates)}[/bold] candidates, "
        f"[{color}][bold]{issue_count}[/bold] confirmed issues[/{color}]\n"
    )

    if not issues and not unverified and not verbose:
        console.print("[green]0 confirmed issues.[/green] All candidates were false positives or test data.")
        return

    issues.sort(key=lambda f: SEVERITY_ORDER.index(f.candidate.severity))

    for finding in issues:
        c = finding.candidate
        sev_color = SEVERITY_COLORS[c.severity]
        console.print(f"[{sev_color}]{c.severity.name}[/{sev_color}]: {c.file_path}:{c.line_number}")
        console.print(f"  Type: {c.pattern_name}")
        console.print(f"  Match: {mask_secret(c.matched_line)}")
        console.print(f"  AI reasoning: [italic]{finding.reasoning}[/italic]")
        console.print(f"  Confidence: {finding.confidence.value}")
        console.print()

    if unverified:
        console.print(f"[yellow]--- {len(unverified)} Unverified (AI validation failed) ---[/yellow]\n")
        for finding in unverified:
            c = finding.candidate
            console.print(f"[yellow]UNVERIFIED[/yellow]: {c.file_path}:{c.line_number}")
            console.print(f"  Type: {c.pattern_name}")
            console.print(f"  Match: {mask_secret(c.matched_line)}")
            console.print(f"  Reason: [italic]{finding.reasoning}[/italic]")
            console.print()

    if verbose:
        non_issues = [
            f for f in result.findings
            if not is_actionable(f) and f not in unverified
        ]
        if non_issues:
            console.print("[dim]--- False Positives / Test Data ---[/dim]\n")
            for finding in non_issues:
                c = finding.candidate
                console.print(f"[dim]FALSE_POSITIVE: {c.file_path}:{c.line_number}[/dim]")
                console.print(f"[dim]  AI reasoning: {finding.reasoning}[/dim]")
                console.print()
