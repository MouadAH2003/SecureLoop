#!/usr/bin/env python3
"""
SecureLoop — Terminal Demo

Steps through four sample findings. The run is simulated: see demo/scenarios.py
for what is sample data and what is computed.

Usage:
  python demo_runner.py
  python demo_runner.py --scenario 1
  python demo_runner.py --all --no-delay
"""

import argparse
import os
import sys
import time

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from demo.scenarios import DISCLAIMER, load_scenarios

# Enable Windows virtual terminal processing if available
if sys.platform == "win32":
    os.system("")

# Initialize console with safe ASCII fallbacks for legacy Windows cmd.exe
console = Console(safe_box=True)


def print_banner():
    console.print(
        Panel(
            f"[bold cyan]SecureLoop demo[/bold cyan]\n[bold yellow]{DISCLAIMER}[/bold yellow]",
            border_style="cyan",
            box=box.ASCII,
        )
    )


def print_step(number: int, name: str, source: str, delay: float):
    """Print a step's title and whether its output is sample data or computed."""
    console.print(f"\n[bold blue]{escape(f'[Agent {number}/5]')}[/bold blue] [bold]{name}[/bold] [dim]({source})[/dim]")
    time.sleep(delay)


def run_scenario(scenario: dict, delay: float = 0.4):
    analysis = scenario["analysis"]

    header = Table(title=escape(scenario["title"]), box=box.ASCII, border_style="yellow")
    header.add_column("Property", style="bold", width=18)
    header.add_column("Details", style="cyan")
    header.add_row("Finding", scenario["id"])
    header.add_row("CWE / CVE", analysis["cve_id"])
    header.add_row("Severity", scenario["severity"])
    header.add_row("Location", f"{scenario['file']}:{scenario['line']}")
    header.add_row("Code", escape(scenario["snippet"]))
    console.print(header)

    print_step(1, "Context Collector", "sample finding", delay)
    console.print(Panel(Syntax(scenario["before_code"], "javascript"), box=box.ASCII))

    print_step(2, "Analyzer", "sample answer", delay)
    console.print(escape(analysis["exploitability_reasoning"]))

    if not scenario["is_exploitable"]:
        console.print(
            "\n[bold green]Not exploitable, so the flow stops here.[/bold green] "
            "In a live run the finding would be dismissed.\n"
        )
        return

    console.print(f"Exploitable. Fix class: [bold]{analysis['fix_class']}[/bold]")

    print_step(3, "Fixer", "sample answer, shown as a diff against the demo app", delay)
    console.print(Panel(Syntax(scenario["fix"]["fix_diff"], "diff"), box=box.ASCII))
    console.print(Panel(Syntax(scenario["generated_test"], "javascript"), box=box.ASCII))

    print_step(4, "Compliance Mapper", "computed by tools/compliance_engine.py", delay)
    console.print(escape(scenario["compliance"]["compliance_summary"]))

    print_step(5, "MR Creator", "risk and dependency scores computed by tools/", delay)
    console.print(Panel(Syntax(scenario["mr_description"], "markdown", word_wrap=True), box=box.ASCII))
    console.print("[bold green]Done.[/bold green] In a live run, this would open a merge request for review.\n")


def main():
    scenarios = load_scenarios()
    numbers = [str(i) for i in range(1, len(scenarios) + 1)]

    parser = argparse.ArgumentParser(description="SecureLoop demo with sample data")
    parser.add_argument("--scenario", "-s", choices=numbers, help="Run one scenario")
    parser.add_argument("--all", "-a", action="store_true", help="Run every scenario")
    parser.add_argument("--no-delay", action="store_true", help="Don't pause between steps")
    args = parser.parse_args()

    print_banner()
    delay = 0.0 if args.no_delay else 0.4

    choice = args.scenario or ("A" if args.all else None)
    if choice is None:
        menu = Table(title="Choose a scenario", box=box.ASCII, border_style="cyan")
        menu.add_column("Key", justify="center")
        menu.add_column("Scenario")
        menu.add_column("Severity", justify="center")
        for number, scenario in zip(numbers, scenarios):
            menu.add_row(number, escape(scenario["title"]), scenario["severity"])
        menu.add_row("A", "Run all of them", "")
        console.print(menu)
        try:
            choice = console.input(f"Enter 1-{numbers[-1]} or A (default: 1): ").strip().upper() or "1"
        except (KeyboardInterrupt, EOFError):
            console.print("\nStopped.")
            return
        if choice != "A" and choice not in numbers:
            console.print(f"[red]There is no scenario {escape(choice)}.[/red]")
            sys.exit(1)

    for number, scenario in zip(numbers, scenarios):
        if choice in ("A", number):
            run_scenario(scenario, delay)


if __name__ == "__main__":
    main()
