from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from mcp_safe_runner import __version__
from mcp_safe_runner.fingerprint.store import FingerprintStore
from mcp_safe_runner.install.clients import known_client_names
from mcp_safe_runner.install.manager import apply_install_plan, build_install_plans, restore
from mcp_safe_runner.policy.model import write_default_policy
from mcp_safe_runner.proxy.stdio_proxy import StdioProxy
from mcp_safe_runner.scan.scanner import ScanReport, scan
from mcp_safe_runner.severity import SEVERITY_ORDER, severity_gte

app = typer.Typer(
    no_args_is_help=True, help="MCP Safe Runner: a tiny local firewall for MCP servers."
)
policy_app = typer.Typer(no_args_is_help=True, help="Manage policy.yaml.")
console = Console()


def _severity_style(severity: str) -> str:
    return {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "green",
        "info": "dim",
    }.get(severity, "white")


def _render_scan(report: ScanReport) -> None:
    console.print("[bold]MCP Safe Runner[/bold]")
    console.print()
    console.print(f"Found {len(report.servers)} MCP servers.")
    console.print()
    if not report.servers:
        console.print("No MCP server configs found in known locations.")
        console.print("Try: [bold]msr scan ~/.cursor/mcp.json[/bold]")
        return
    for server in sorted(
        report.servers, key=lambda item: SEVERITY_ORDER[item.severity], reverse=True
    ):
        console.print(
            f"[{_severity_style(server.severity)}]{server.severity.upper()}[/{_severity_style(server.severity)}]  [bold]{server.name}[/bold]"
        )
        console.print(f"  client: {server.client}")
        console.print(f"  config: {server.config_path}")
        console.print(f"  command: {server.command_line}")
        if server.findings:
            console.print("  reason:")
            for finding in server.findings:
                console.print(f"    - {finding.message}")
        else:
            console.print("  reason:")
            console.print("    - no sensitive env vars")
            console.print("    - no suspicious command patterns")
        console.print()
    console.print("Next:")
    console.print("  msr install --all --dry-run")
    console.print("  msr install --all")


@app.command()
def version() -> None:
    """Print the version."""
    console.print(__version__)


PATHS_ARGUMENT = typer.Argument(help="Optional MCP config files to scan.")
JSON_OPTION = typer.Option("--json", help="Emit JSON.")
FAIL_ON_OPTION = typer.Option(
    "--fail-on", help="Exit non-zero if this severity or higher is found."
)
CLIENT_SCAN_OPTION = typer.Option(
    "--client", help=f"Client to scan: {', '.join(known_client_names())}."
)
CLIENT_WRAP_OPTION = typer.Option(
    "--client", help=f"Client to wrap: {', '.join(known_client_names())}."
)
CLIENT_DIFF_OPTION = typer.Option(
    "--client", help=f"Client to diff: {', '.join(known_client_names())}."
)
CLIENT_RESTORE_OPTION = typer.Option(
    "--client", help=f"Client to restore: {', '.join(known_client_names())}."
)
ALL_WRAP_OPTION = typer.Option("--all", help="Wrap all discovered clients.")
DRY_RUN_OPTION = typer.Option("--dry-run", help="Only show the diff.")
ALL_DIFF_OPTION = typer.Option("--all", help="Diff all discovered clients.")
ALL_RESTORE_OPTION = typer.Option("--all", help="Restore all wrapped clients.")
SERVER_ARGUMENT = typer.Argument(help="Optional server name.")
APPROVE_SERVER_ARGUMENT = typer.Argument(help="Server name to approve.")
POLICY_OUTPUT_OPTION = typer.Option("--output", "-o", help="Policy path.")
FORCE_OPTION = typer.Option("--force", help="Overwrite an existing policy.")
RUN_SERVER_OPTION = typer.Option("--server", help="Logical MCP server name.")
RUN_POLICY_OPTION = typer.Option("--policy", help="Policy YAML path.")


@app.command(name="scan")
def scan_command(
    paths: Annotated[list[Path] | None, PATHS_ARGUMENT] = None,
    json_output: Annotated[bool, JSON_OPTION] = False,
    fail_on: Annotated[str, FAIL_ON_OPTION] = "critical",
    client: Annotated[str | None, CLIENT_SCAN_OPTION] = None,
) -> None:
    """Scan MCP client configs for risky server startup settings."""
    report = scan(paths=paths, client=client, all_clients=client is None)
    if json_output:
        console.print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    else:
        _render_scan(report)
    if any(severity_gte(server.severity, fail_on) for server in report.servers):
        raise typer.Exit(1)


@app.command()
def install(
    client: Annotated[str | None, CLIENT_WRAP_OPTION] = None,
    all_clients: Annotated[bool, ALL_WRAP_OPTION] = False,
    dry_run: Annotated[bool, DRY_RUN_OPTION] = False,
) -> None:
    """Wrap existing MCP servers with absolute Safe Runner launchers."""
    plans = build_install_plans(client=client, all_clients=all_clients or client is None)
    changed = [plan for plan in plans if plan.changed]
    if not changed:
        console.print("No MCP configs need wrapping.")
        return
    for plan in changed:
        console.print(f"[bold]{plan.client}[/bold] {plan.path}")
        console.print(plan.diff())
    if dry_run:
        console.print("Dry run only. No files changed.")
        return
    for plan in changed:
        launchers = apply_install_plan(plan)
        console.print(f"Wrapped {len(launchers)} server(s) in {plan.path}")
        console.print("Backup created before modifying the config.")


@app.command()
def diff(
    client: Annotated[str | None, CLIENT_DIFF_OPTION] = None,
    all_clients: Annotated[bool, ALL_DIFF_OPTION] = False,
) -> None:
    """Show the install diff without modifying files."""
    plans = build_install_plans(client=client, all_clients=all_clients or client is None)
    changed = [plan for plan in plans if plan.changed]
    if not changed:
        console.print("No MCP configs need wrapping.")
        return
    for plan in changed:
        console.print(plan.diff())


@app.command()
def uninstall(
    client: Annotated[str | None, CLIENT_RESTORE_OPTION] = None,
    all_clients: Annotated[bool, ALL_RESTORE_OPTION] = False,
) -> None:
    """Restore configs from the backups created by install."""
    restored = restore(client=client, all_clients=all_clients or client is None)
    if not restored:
        console.print("No MCP Safe Runner backups were restored.")
        return
    for path in restored:
        console.print(f"Restored {path}")


@app.command()
def review(server: Annotated[str | None, SERVER_ARGUMENT] = None) -> None:
    """Review pending tool fingerprints."""
    store = FingerprintStore()
    pending = store.pending(server)
    if server and not pending:
        console.print(f"No pending fingerprints for {server}.")
        return
    if not server and not pending:
        console.print("No pending fingerprints.")
        return
    items = {server: pending} if server else pending
    for server_name, record in items.items():
        console.print(f"[bold]Server:[/bold] {server_name}")
        for reason in record.get("reasons", []):
            console.print(f"  - {reason}")
        changed = record.get("changed_fields", {})
        if changed:
            console.print("  Changed fields:")
            for tool, fields in changed.items():
                console.print(f"    {tool}: {', '.join(fields)}")
        tools = record.get("tools", {})
        table = Table(show_header=True, header_style="bold")
        table.add_column("Tool")
        table.add_column("Fingerprint")
        for tool, info in sorted(tools.items()):
            table.add_row(tool, str(info.get("fingerprint", "")))
        console.print(table)
        console.print(f"Approve with: msr approve {server_name}")


@app.command()
def approve(server: Annotated[str, APPROVE_SERVER_ARGUMENT]) -> None:
    """Approve the pending fingerprint for a server."""
    store = FingerprintStore()
    if not store.approve(server):
        console.print(f"No pending fingerprints for {server}.")
        raise typer.Exit(1)
    console.print(f"Approved fingerprints for {server}.")


@policy_app.command("init")
def policy_init(
    output: Annotated[Path | None, POLICY_OUTPUT_OPTION] = None,
    force: Annotated[bool, FORCE_OPTION] = False,
) -> None:
    """Write a starter policy.yaml."""
    try:
        path = write_default_policy(output, overwrite=force)
    except FileExistsError as exc:
        console.print(f"Policy already exists: {exc.filename}")
        console.print("Use --force to overwrite it.")
        raise typer.Exit(1) from exc
    console.print(f"Wrote {path}")


app.add_typer(policy_app, name="policy")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    server: Annotated[str, RUN_SERVER_OPTION],
    policy: Annotated[Path | None, RUN_POLICY_OPTION] = None,
) -> None:
    """Run the stdio MCP proxy around a real server command."""
    command = list(ctx.args)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        console.print("Missing command after --", style="red")
        raise typer.Exit(2)
    proxy = StdioProxy(server=server, command=command, policy_path=policy)
    raise typer.Exit(proxy.run())


def main() -> None:
    app(prog_name="msr")
