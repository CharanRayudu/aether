"""AEGIS CLI — Command-line interface for the autonomous bug bounty system.

Role: Shell.

Commands:
  aegis scan <target>    Run full 7-phase pipeline
  aegis hunt <target>    Start 24/7 autonomous hunting
  aegis daemon           Cron-scheduled continuous scanning
  aegis worker           Start Temporal worker process
  aegis findings         View stored findings
  aegis graph            Show knowledge graph stats
  aegis skills           List accumulated skill documents
  aegis journal          View hunt journal
  aegis status           Configuration health check
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

console = Console()


def _banner():
    banner = Text()
    banner.append("    ___   _____ ______________\n", style="bold green")
    banner.append("   /   | / ____/ ____/  _/ ___/\n", style="bold green")
    banner.append("  / /| |/ __/ / / __ / / \\__ \\ \n", style="bold green")
    banner.append(" / ___ / /___/ /_/ // / ___/ /\n", style="bold green")
    banner.append("/_/  |_\\____/\\____/___//____/ \n", style="bold green")
    banner.append("  Autonomous Bug Bounty Hunter\n", style="dim")
    console.print(banner)


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging")
def cli(verbose: bool):
    """AEGIS — Autonomous Black-Box Bug Bounty System"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )


@cli.command()
@click.argument("target")
@click.option("--temporal", is_flag=True, help="Run via Temporal workflow")
def scan(target: str, temporal: bool):
    """Run full 7-phase scan pipeline on a target."""
    _banner()
    console.print(f"[bold green]Target:[/] {target}")

    if temporal:
        asyncio.run(_scan_temporal(target))
    else:
        asyncio.run(_scan_direct(target))


async def _scan_direct(target: str):
    from aegis.foundation.config import AegisConfig
    from aegis.foundation.llm_router import LLMRouter
    from aegis.foundation.scope import ScopeEnforcer
    from aegis.core.tool_runner import ToolRunner
    from aegis.shell.orchestrator import Orchestrator

    config = AegisConfig.load()
    router = LLMRouter(config)

    all_domains = [target]
    for t in config.targets:
        all_domains.extend(t.domains)

    scope = ScopeEnforcer(all_domains)
    runner = ToolRunner(scope, rate_limit=config.rate_limit_per_second)
    orchestrator = Orchestrator(config, router, runner)

    try:
        with console.status("[bold green]Running 7-phase pipeline..."):
            state = await orchestrator.run_full_scan(target)
    finally:
        orchestrator.cleanup()

    # Display results
    if state.validated_findings:
        table = Table(title="Confirmed Findings")
        table.add_column("Type", style="red")
        table.add_column("Severity", style="yellow")
        table.add_column("Endpoint")
        table.add_column("Confidence")
        table.add_column("Gate")

        for f in state.validated_findings:
            table.add_row(
                f.get("vuln_type", "?"),
                f.get("severity", "?"),
                f.get("endpoint", "?")[:50],
                str(f.get("confidence", 0)),
                f.get("gate", "?"),
            )
        console.print(table)
    else:
        console.print("[yellow]No confirmed vulnerabilities found.[/]")

    console.print(f"\n[dim]Duration: {state.phase_results and 'Complete' or 'N/A'}[/]")
    console.print(f"[dim]Phases: {', '.join(state.phase_results.keys())}[/]")


async def _scan_temporal(target: str):
    from temporalio.client import Client
    from aegis.foundation.config import AegisConfig

    config = AegisConfig.load()
    client = await Client.connect(config.temporal_host, namespace=config.temporal_namespace)

    from aegis.shell.workflows import ScanWorkflow
    result = await client.execute_workflow(
        ScanWorkflow.run, target,
        id=f"aegis-scan-{uuid.uuid4().hex[:8]}",
        task_queue=config.task_queue,
    )
    console.print(json.dumps(result, indent=2))


@cli.command()
@click.argument("target")
@click.option("--cycles", default=25, help="Max hunting cycles")
def hunt(target: str, cycles: int):
    """Start 24/7 autonomous hunting on a target."""
    _banner()
    console.print(f"[bold green]Hunt Mode:[/] {target} ({cycles} cycles)")
    asyncio.run(_hunt(target, cycles))


async def _hunt(target: str, cycles: int):
    from aegis.foundation.config import AegisConfig
    from aegis.foundation.llm_router import LLMRouter
    from aegis.foundation.scope import ScopeEnforcer
    from aegis.core.tool_runner import ToolRunner
    from aegis.shell.orchestrator import Orchestrator

    config = AegisConfig.load()
    router = LLMRouter(config)

    all_domains = [target]
    for t in config.targets:
        all_domains.extend(t.domains)

    scope = ScopeEnforcer(all_domains)
    runner = ToolRunner(scope, rate_limit=config.rate_limit_per_second)
    orchestrator = Orchestrator(config, router, runner)

    try:
        results = await orchestrator.run_continuous_hunt([target], cycles)
        total_findings = sum(len(r.validated_findings) for r in results)
        console.print(f"\n[bold green]Hunt complete:[/] {len(results)} cycles, {total_findings} findings")
    finally:
        orchestrator.cleanup()


@cli.command()
def daemon():
    """Start 24/7 cron-scheduled daemon."""
    _banner()
    console.print("[bold green]Starting AEGIS Daemon...[/]")

    from aegis.foundation.config import AegisConfig
    config = AegisConfig.load()
    targets = []
    for t in config.targets:
        targets.extend(t.domains)

    if not targets:
        console.print("[red]No targets configured in config.yaml[/]")
        return

    console.print(f"Targets: {', '.join(targets)}")
    asyncio.run(_daemon_temporal(targets))


async def _daemon_temporal(targets: list[str]):
    from temporalio.client import Client
    from aegis.foundation.config import AegisConfig
    from aegis.shell.workflows import DaemonWorkflow

    config = AegisConfig.load()
    client = await Client.connect(config.temporal_host, namespace=config.temporal_namespace)

    result = await client.execute_workflow(
        DaemonWorkflow.run, [targets, 6],
        id=f"aegis-daemon-{uuid.uuid4().hex[:8]}",
        task_queue=config.task_queue,
    )
    console.print(json.dumps(result, indent=2))


@cli.command()
def worker():
    """Start Temporal worker process."""
    _banner()
    console.print("[bold green]Starting AEGIS Worker...[/]")
    from aegis.shell.workflows.worker import main
    main()


@cli.command()
@click.option("--target", "-t", default="", help="Filter by target")
@click.option("--severity", "-s", default="", help="Filter by severity")
@click.option("--search", "-q", default="", help="Full-text search")
def findings(target: str, severity: str, search: str):
    """View stored findings."""
    from aegis.foundation.config import AegisConfig
    from aegis.engine.learn.findings_db import FindingsDB

    config = AegisConfig.load()
    db = FindingsDB(config.data_dir)

    if search:
        results = db.search(search)
    else:
        results = db.get_findings(target=target, severity=severity)

    if not results:
        console.print("[yellow]No findings found.[/]")
        return

    table = Table(title=f"Findings ({len(results)})")
    table.add_column("ID", style="dim")
    table.add_column("Type", style="red")
    table.add_column("Severity", style="yellow")
    table.add_column("Target")
    table.add_column("Endpoint")
    table.add_column("State")
    table.add_column("Confidence")

    for f in results:
        table.add_row(
            str(f.id), f.vuln_type, f.severity,
            f.target[:30], f.endpoint[:40], f.state, str(f.confidence),
        )
    console.print(table)

    stats = db.get_stats()
    console.print(f"\n[dim]Total: {stats['total']} | By severity: {stats['by_severity']}[/]")
    db.close()


@cli.command()
def graph():
    """Show knowledge graph statistics."""
    from aegis.foundation.config import AegisConfig
    from aegis.engine.learn.knowledge_graph import KnowledgeGraph

    config = AegisConfig.load()
    kg = KnowledgeGraph(config.data_dir)
    stats = kg.get_stats()

    panel = Panel(
        "\n".join(f"  {k}: {v}" for k, v in stats.items()),
        title="Knowledge Graph",
        border_style="green",
    )
    console.print(panel)


@cli.command()
def skills():
    """List accumulated skill documents."""
    from aegis.foundation.config import AegisConfig
    from aegis.engine.learn.skill_store import SkillStore

    config = AegisConfig.load()
    store = SkillStore(config.data_dir)
    all_skills = store.get_all_skills()

    if not all_skills:
        console.print("[yellow]No skills stored yet. Skills are created after successful exploits.[/]")
        return

    table = Table(title=f"Attack Skills ({len(all_skills)})")
    table.add_column("Name")
    table.add_column("Vuln Class", style="red")
    table.add_column("Tech Stack")
    table.add_column("Created")

    for s in all_skills:
        table.add_row(
            s["name"], s["vuln_class"],
            ", ".join(s.get("tech_stack", [])),
            str(s.get("created_at", "")),
        )
    console.print(table)


@cli.command()
@click.option("--search", "-q", default="", help="Search journal entries")
@click.option("--limit", "-n", default=20, help="Number of entries")
def journal(search: str, limit: int):
    """View hunt journal entries."""
    from aegis.foundation.config import AegisConfig
    from aegis.engine.learn.hunt_journal import HuntJournal

    config = AegisConfig.load()
    hj = HuntJournal(config.data_dir)

    entries = hj.search(search) if search else hj.get_recent(limit)

    if not entries:
        console.print("[yellow]No journal entries yet.[/]")
        return

    for entry in entries[-limit:]:
        console.print(f"[dim]{entry.get('ts', '')}[/] [{entry.get('agent', '')}] "
                       f"{entry.get('action', '')}: {json.dumps(entry.get('details', {}), default=str)[:100]}")


@cli.command()
def status():
    """Configuration and system health check."""
    _banner()
    from aegis.foundation.config import AegisConfig

    config = AegisConfig.load()

    checks = []
    checks.append(("LLM Provider", config.llm_provider, bool(config.openrouter_api_key or config.openai_api_key)))
    checks.append(("OpenRouter Key", "***" + config.openrouter_api_key[-4:] if config.openrouter_api_key else "Not set",
                    bool(config.openrouter_api_key)))
    checks.append(("OpenAI Key", "***" + config.openai_api_key[-4:] if config.openai_api_key else "Not set",
                    bool(config.openai_api_key)))
    checks.append(("Codex", "Enabled" if config.codex_enabled else "Disabled", True))
    checks.append(("Targets", str(len(config.targets)) + " configured", bool(config.targets)))
    checks.append(("Discord", "Configured" if config.discord_webhook else "Not set", True))
    checks.append(("Telegram", "Configured" if config.telegram_bot_token else "Not set", True))
    checks.append(("Slack", "Configured" if config.slack_webhook else "Not set", True))
    checks.append(("Temporal", config.temporal_host, True))
    checks.append(("Consensus Threshold", f"{config.consensus_threshold}/6", True))
    checks.append(("Confidence Promotion", f">= {config.confidence_promotion}", True))
    checks.append(("Confidence Review", f">= {config.confidence_review}", True))

    table = Table(title="AEGIS System Status")
    table.add_column("Component")
    table.add_column("Value")
    table.add_column("Status")

    for name, value, ok in checks:
        status_text = "[green]OK[/]" if ok else "[red]MISSING[/]"
        table.add_row(name, str(value), status_text)

    console.print(table)

    # Model assignments
    console.print("\n[bold]Model Assignments:[/]")
    models = config.models
    for field_name in ["orchestrator", "scope", "recon", "analysis", "exploit",
                        "validate", "report", "learn"]:
        console.print(f"  {field_name}: [cyan]{getattr(models, field_name)}[/]")


def main():
    cli()


if __name__ == "__main__":
    main()
