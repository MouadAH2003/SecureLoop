#!/usr/bin/env python3
"""
SecureLoop — Interactive Multi-Agent DevSecOps Pipeline Demo Runner
Uses Rich with Windows CP1252 100% clean-character formatting.

Usage:
  python demo_runner.py
  python demo_runner.py --scenario 1
  python demo_runner.py --all --no-delay
"""

import sys
import os
import time
import argparse
from typing import Dict, Any

# Enable Windows virtual terminal processing if available
if sys.platform == "win32":
    os.system("")

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax
from rich.text import Text
from rich import box

# Initialize console with safe ASCII fallbacks for legacy Windows cmd.exe
console = Console(safe_box=True)

SCENARIOS = {
    "1": {
        "title": "SQL Injection (CWE-89) in Express.js Route",
        "vuln_id": "SEC-2026-0891",
        "cve_id": "CWE-89",
        "severity": "CRITICAL",
        "file": "demo/vulnerable_app/app.js",
        "line": 114,
        "raw_code": 'const query = "SELECT * FROM users WHERE id = \'" + userId + "\'";',
        "description": "Untrusted user input interpolated directly into raw SQLite query string.",
        "is_exploitable": True,
        "fix_class": "parameterized_query",
        "patch_diff": """--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -110,8 +110,8 @@ app.get('/users', (req, res) => {
     const userId = req.query.id;
 
-    // VULNERABLE: Direct string interpolation in SQL query
-    const query = "SELECT * FROM users WHERE id = '" + userId + "'";
-    db.get(query, (err, row) => {
+    // FIXED: Parameterized query prevents SQL injection
+    const query = "SELECT * FROM users WHERE id = ?";
+    db.get(query, [userId], (err, row) => {
         if (err) {
             return res.status(500).json({ error: err.message });
         }""",
        "test_diff": """describe('GET /users - SQL Injection Protection', () => {
    it('should safely handle malicious SQL payloads without executing them', async () => {
        const res = await request(app).get('/users?id=1 OR 1=1 --');
        expect(res.status).toBe(404); // Payload treated as literal string, no rows matched
    });
});""",
        "owasp": {"id": "A03:2021", "name": "Injection", "desc": "User-supplied data not validated or parameterized."},
        "nist": {"id": "SI-10", "name": "Information Input Validation", "family": "SI - System and Information Integrity"},
        "cis": {"id": "16.2", "name": "Software Development Security Testing"},
        "risk_score": "2/10 (Low Deployment Risk)",
        "energy_impact": "Negligible compute overhead; parameterized queries utilize SQLite statement caching."
    },
    "2": {
        "title": "Cross-Site Scripting (XSS / CWE-79) in Search Endpoint",
        "vuln_id": "SEC-2026-0079",
        "cve_id": "CWE-79",
        "severity": "HIGH",
        "file": "demo/vulnerable_app/app.js",
        "line": 142,
        "raw_code": '<p>You searched for: ${searchQuery}</p>',
        "description": "Reflected query parameter rendered into HTML body without entity encoding.",
        "is_exploitable": True,
        "fix_class": "output_encoding",
        "patch_diff": """--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -138,7 +138,8 @@ app.get('/search', (req, res) => {
     const searchQuery = req.query.q || '';
+    const escapeHtml = (str) => String(str).replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[s]);
 
-    res.send(`
+    res.send(`
     <html>
       <head><title>Search Results</title></head>
       <body>
         <h1>Search Results</h1>
-        <p>You searched for: ${searchQuery}</p>
+        <p>You searched for: ${escapeHtml(searchQuery)}</p>""",
        "test_diff": """describe('GET /search - XSS Sanitization', () => {
    it('should escape HTML script tags in search query', async () => {
        const res = await request(app).get('/search?q=<script>alert(1)</script>');
        expect(res.text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
        expect(res.text).not.toContain('<script>');
    });
});""",
        "owasp": {"id": "A03:2021", "name": "Injection", "desc": "Reflected cross-site scripting flaw."},
        "nist": {"id": "SI-10", "name": "Information Input Validation", "family": "SI - System and Information Integrity"},
        "cis": {"id": "16.2", "name": "Software Development Security Testing"},
        "risk_score": "1/10 (Low Deployment Risk)",
        "energy_impact": "Zero additional dependencies introduced; native regex escaping executed in O(N)."
    },
    "3": {
        "title": "Vulnerable & Bloated Dependency: lodash@4.17.11 (CVE-2020-8203)",
        "vuln_id": "SEC-2026-8203",
        "cve_id": "CVE-2020-8203",
        "severity": "HIGH",
        "file": "demo/vulnerable_app/package.json",
        "line": 15,
        "raw_code": '"lodash": "^4.17.11"',
        "description": "Prototype pollution via _.merge and massive 1.2MB unused bundle bloat.",
        "is_exploitable": True,
        "fix_class": "dependency_removal",
        "patch_diff": """--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -16,1 +16,0 @@
-const _ = require('lodash');
@@ -168,2 +167,2 @@ app.post('/config', (req, res) => {
-    // VULNERABLE: lodash@4.17.11 merge is susceptible to prototype pollution
-    const mergedConfig = _.merge({}, defaults, userConfig);
+    // SAFE: Native Object spread eliminates prototype pollution & 1.2MB dependency
+    const mergedConfig = { ...defaults, ...userConfig };""",
        "test_diff": """describe('POST /config - Safe Object Merging', () => {
    it('should reject prototype pollution attempts', async () => {
        const payload = JSON.parse('{"__proto__": {"polluted": true}}');
        await request(app).post('/config').send(payload);
        expect({}.polluted).toBeUndefined();
    });
});""",
        "owasp": {"id": "A06:2021", "name": "Vulnerable and Outdated Components", "desc": "Unpatched known vulnerable library in production."},
        "nist": {"id": "SA-11", "name": "Developer Security Testing and Evaluation", "family": "SA - System and Services Acquisition"},
        "cis": {"id": "2.2", "name": "Ensure Authorized Software is Supported"},
        "risk_score": "2/10 (Low Deployment Risk)",
        "energy_impact": "[GREEN AGENT] ~1.2MB bundle size removed; ~0.3ms faster container cold start; 0.24g CO2 saved per 1k requests."
    },
    "4": {
        "title": "False Positive: Static Mock Token in Test Directory",
        "vuln_id": "SEC-2026-9912",
        "cve_id": "CWE-798",
        "severity": "MEDIUM",
        "file": "tests/test_mock_keys.js",
        "line": 4,
        "raw_code": 'const MOCK_TOKEN = "TEST_SAMPLE_BEARER_991823719";',
        "description": "Hardcoded secret flagged by AST scanner in mock unit test directory.",
        "is_exploitable": False,
        "fix_class": "none",
        "reasoning": "The detected string is located in a mock unit test fixture in /tests/ directory. It contains no live credentials, is never bundled in production, and is only utilized for local assertion tests.",
        "dismissal_reason": "False Positive: Non-production test credential fixture (Context Verified)."
    }
}

def print_banner():
    banner_text = Text()
    banner_text.append("[SECURELOOP] AUTONOMOUS MULTI-AGENT DEVSECOPS PIPELINE\n", style="bold cyan")
    banner_text.append("From Vulnerability Detection to Merge-Ready PR with Zero Developer Overhead", style="dim white")
    console.print(Panel(banner_text, border_style="cyan", box=box.ASCII))

def simulate_step(agent_num: int, name: str, desc: str, delay: float = 0.4):
    console.print(f"\n[bold blue][Agent {agent_num}/5][/bold blue] [bold white]>> Initializing: {name}[/bold white]")
    console.print(f"[dim]   Role: {desc}[/dim]")
    if delay > 0:
        time.sleep(delay)

def run_scenario(key: str, data: Dict[str, Any], no_delay: bool = False):
    delay = 0.0 if no_delay else 0.4

    # Scenario Header Table
    header_table = Table(title=f"SCENARIO {key}: {data['title']}", box=box.ASCII, border_style="yellow")
    header_table.add_column("Property", style="bold white", width=18)
    header_table.add_column("Details", style="cyan")

    sev_color = "red" if data['severity'] == "CRITICAL" else "yellow"
    header_table.add_row("Vulnerability ID", data['vuln_id'])
    header_table.add_row("CWE / CVE", data['cve_id'])
    header_table.add_row("Severity", f"[{sev_color} bold]{data['severity']}[/{sev_color} bold]")
    header_table.add_row("Target Location", f"{data['file']}:{data['line']}")
    header_table.add_row("Source Snippet", f"`{data['raw_code']}`")

    console.print(header_table)

    # Step 1: Context Collector
    simulate_step(1, "Context Collector", "Gathers source AST, test files, git blame, CODEOWNERS, and style conventions", delay)
    console.print(f"[green]   [OK] Source AST extracted from: [bold]{data['file']}[/bold][/green]")
    console.print(f"[green]   [OK] Resolved CODEOWNERS: @appsec-lead, @backend-core[/green]")
    console.print(f"[green]   [OK] Context bundle assembled (ESLint + Prettier config + test suites)[/green]")

    # Step 2: Analyzer
    simulate_step(2, "Analyzer (Powered by Claude)", "Deep reasoning on exploitability, dataflow tracing, and risk classification", delay)
    
    if not data["is_exploitable"]:
        console.print(f"[bold yellow]   [WARN] Analyzer Outcome: NOT EXPLOITABLE IN CONTEXT[/bold yellow]")
        console.print(f"[dim]   [AI] Claude Reasoning: \"{data['reasoning']}\"[/dim]")
        
        dismiss_panel = Panel(
            f"[bold green][OK] [EARLY TERMINATION] Vulnerability automatically dismissed in dashboard.[/bold green]\n"
            f"[dim]Reason logged: {data['dismissal_reason']}\n"
            f"Saved 100% developer triage time. Zero unnecessary PR noise generated.[/dim]",
            border_style="green",
            box=box.ASCII,
            title="Auto-Dismissal Action"
        )
        console.print(dismiss_panel)
        return

    console.print(f"[green]   [OK] Exploitability Confirmed: Taint path traced from request param to sink[/green]")
    console.print(f"[green]   [OK] Fix Classification: [bold]{data['fix_class']}[/bold][/green]")
    console.print(f"[green]   [OK] AI Reasoning Confidence: 98.4%[/green]")

    # Step 3: Fixer
    simulate_step(3, "Fixer", "Synthesizes style-matched unified diff patch and creates regression test suite", delay)
    console.print("\n[bold cyan]   [Generated Unified Diff Patch][/bold cyan]")
    syntax_diff = Syntax(data["patch_diff"], "diff", theme="monokai", line_numbers=False)
    console.print(Panel(syntax_diff, border_style="blue", box=box.ASCII))

    console.print("[bold cyan]   [Generated Automated Regression Test][/bold cyan]")
    syntax_test = Syntax(data["test_diff"], "javascript", theme="monokai", line_numbers=False)
    console.print(Panel(syntax_test, border_style="blue", box=box.ASCII))

    # Step 4: Compliance Mapper
    simulate_step(4, "Compliance Mapper", "Maps CVE/CWE to OWASP Top 10, NIST 800-53, and CIS Controls", delay)
    comp_table = Table(box=box.ASCII, show_header=True, header_style="bold magenta")
    comp_table.add_column("Framework", width=22)
    comp_table.add_column("Control / Category Mapping")
    comp_table.add_column("Status", style="green")

    comp_table.add_row("OWASP Top 10 (2021)", f"{data['owasp']['id']} -- {data['owasp']['name']}", "[OK] Addressed")
    comp_table.add_row("NIST 800-53 Rev 5", f"{data['nist']['id']} ({data['nist']['name']})", "[OK] Verified")
    comp_table.add_row("CIS Controls v8", f"Control {data['cis']['id']} ({data['cis']['name']})", "[OK] Enforced")
    console.print(comp_table)

    # Step 5: MR Creator
    simulate_step(5, "MR Creator", "Generates comprehensive Merge Request with documentation, risk score & reviewer assignment", delay)

    mr_table = Table(box=box.ASCII, title=f"AUTOMATED MERGE REQUEST READY: !{data['vuln_id']} -- Fix {data['cve_id']}", border_style="green")
    mr_table.add_column("Section", style="bold green", width=20)
    mr_table.add_column("Details", style="white")

    mr_table.add_row("Vulnerability", f"{data['cve_id']} ({data['severity']})")
    mr_table.add_row("Target File", f"{data['file']}:{data['line']}")
    mr_table.add_row("Risk Score", data['risk_score'])
    mr_table.add_row("Compliance", f"OWASP {data['owasp']['id']}, NIST {data['nist']['id']}, CIS {data['cis']['id']}")
    mr_table.add_row("Green Impact", data['energy_impact'])
    mr_table.add_row("Reviewers", "@appsec-lead, @backend-core (Resolved from CODEOWNERS)")

    console.print(mr_table)
    console.print(f"[bold green][SUCCESS] Zero developer triage required. End-to-end pipeline completed in ~2.8s.[/bold green]\n")

def main():
    parser = argparse.ArgumentParser(description="SecureLoop DevSecOps Multi-Agent Pipeline Simulator")
    parser.add_argument("--scenario", "-s", type=str, choices=["1", "2", "3", "4"], help="Run specific scenario (1-4)")
    parser.add_argument("--all", "-a", action="store_true", help="Run all demo scenarios sequentially")
    parser.add_argument("--no-delay", action="store_true", help="Execute without simulation delays for rapid testing")

    args = parser.parse_args()
    print_banner()

    if args.scenario:
        run_scenario(args.scenario, SCENARIOS[args.scenario], args.no_delay)
    elif args.all:
        for key, scenario in SCENARIOS.items():
            run_scenario(key, scenario, args.no_delay)
    else:
        menu_table = Table(title="Select a DevSecOps Remediation Scenario", box=box.ASCII, border_style="cyan")
        menu_table.add_column("Key", style="bold cyan", justify="center", width=6)
        menu_table.add_column("Scenario Title", style="white")
        menu_table.add_column("Severity", justify="center")

        for k, v in SCENARIOS.items():
            sev_style = "bold red" if v['severity'] == "CRITICAL" else ("bold yellow" if v['severity'] == "HIGH" else "bold blue")
            menu_table.add_row(k, v['title'], f"[{sev_style}]{v['severity']}[/{sev_style}]")
        menu_table.add_row("A", "Run All Scenarios Sequentially", "[bold green]BATCH[/bold green]")

        console.print(menu_table)

        try:
            choice = console.input("[bold white]Enter selection [1-4 or A] (default: 1): [/bold white]").strip().upper()
            if not choice:
                choice = "1"
            if choice == "A":
                for key, scenario in SCENARIOS.items():
                    run_scenario(key, scenario, args.no_delay)
            elif choice in SCENARIOS:
                run_scenario(choice, SCENARIOS[choice], args.no_delay)
            else:
                console.print(f"[bold red]Invalid option. Running default Scenario 1.[/bold red]")
                run_scenario("1", SCENARIOS["1"], args.no_delay)
        except KeyboardInterrupt:
            console.print("\n[yellow]Demo aborted.[/yellow]")
            sys.exit(0)

if __name__ == "__main__":
    main()
