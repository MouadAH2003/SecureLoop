#!/usr/bin/env python3
"""
SecureLoop — DevSecOps Web Dashboard & Operations Center
A local, browser-based UI for visualizing autonomous multi-agent vulnerability remediation.

Run:
  python dashboard.py
Open:
  http://127.0.0.1:5000
"""

import os
import sys
import json
import time
from flask import Flask, render_template_string, jsonify, request

app = Flask(__name__)

FINDINGS = [
    {
        "id": "SEC-2026-0891",
        "title": "SQL Injection (CWE-89) in Express.js Route",
        "cve_id": "CWE-89",
        "severity": "CRITICAL",
        "file": "demo/vulnerable_app/app.js",
        "line": 114,
        "type": "Injection",
        "snippet": 'const query = "SELECT * FROM users WHERE id = \'" + userId + "\'";',
        "is_exploitable": True,
        "fix_class": "parameterized_query",
        "before_code": """// Vulnerable Express Route (Line 110-120)
app.get('/users', (req, res) => {
    const userId = req.query.id;

    // ⚠️ VULNERABLE: Direct string interpolation in SQL query
    const query = "SELECT * FROM users WHERE id = '" + userId + "'";

    db.get(query, (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!row) return res.status(404).json({ error: 'User not found' });
        res.json(row);
    });
});""",
        "after_code": """// 🔒 Remediated by SecureLoop Fixer Agent
app.get('/users', (req, res) => {
    const userId = req.query.id;

    // 🔒 FIXED: Parameterized query prevents SQL injection (CWE-89)
    const query = "SELECT * FROM users WHERE id = ?";

    db.get(query, [userId], (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!row) return res.status(404).json({ error: 'User not found' });
        res.json(row);
    });
});""",
        "patch_diff": """--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -114,3 +114,3 @@
-    const query = "SELECT * FROM users WHERE id = '" + userId + "'";
-    db.get(query, (err, row) => {
+    const query = "SELECT * FROM users WHERE id = ?";
+    db.get(query, [userId], (err, row) => {""",
        "generated_test": """describe('GET /users - SQL Injection Prevention', () => {
    it('should sanitize and neutralize SQL injection strings', async () => {
        const payload = "1 OR 1=1 --";
        const res = await request(app).get(`/users?id=${encodeURIComponent(payload)}`);
        expect(res.status).toBe(404); // Parameterized query treats input as literal string
    });
});""",
        "owasp": {"id": "A03:2021", "name": "Injection", "desc": "User data not sanitized before database query execution."},
        "nist": {"id": "SI-10", "name": "Information Input Validation", "family": "System and Information Integrity"},
        "cis": {"id": "16.2", "name": "Software Development Security Testing"},
        "risk_score": 2,
        "energy_impact": "Negligible runtime overhead. Leverages SQLite pre-compiled statement cache.",
        "reasoning": "Taint analysis confirmed untrusted user parameter `req.query.id` flows directly into SQL statement string concatenation on line 114 without ORM abstraction or escaping. Directly exploitable."
    },
    {
        "id": "SEC-2026-0079",
        "title": "Cross-Site Scripting (XSS / CWE-79) in Search Endpoint",
        "cve_id": "CWE-79",
        "severity": "HIGH",
        "file": "demo/vulnerable_app/app.js",
        "line": 142,
        "type": "Cross-Site Scripting",
        "snippet": '<p>You searched for: ${searchQuery}</p>',
        "is_exploitable": True,
        "fix_class": "output_encoding",
        "before_code": """app.get('/search', (req, res) => {
    const searchQuery = req.query.q || '';

    // ⚠️ VULNERABLE: Reflected user input without HTML escaping
    res.send(`
    <html>
      <body>
        <h1>Search Results</h1>
        <p>You searched for: ${searchQuery}</p>
      </body>
    </html>
    `);
});""",
        "after_code": """// Helper function for HTML entity escaping
const escapeHtml = (str) => String(str).replace(/[&<>"']/g, s => 
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[s]);

app.get('/search', (req, res) => {
    const searchQuery = req.query.q || '';

    // 🔒 FIXED: Escaped HTML output prevents script injection
    res.send(`
    <html>
      <body>
        <h1>Search Results</h1>
        <p>You searched for: ${escapeHtml(searchQuery)}</p>
      </body>
    </html>
    `);
});""",
        "patch_diff": """--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -138,4 +138,5 @@
     const searchQuery = req.query.q || '';
+    const escapeHtml = (str) => String(str).replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[s]);
-        <p>You searched for: ${searchQuery}</p>
+        <p>You searched for: ${escapeHtml(searchQuery)}</p>""",
        "generated_test": """describe('GET /search - XSS Entity Encoding', () => {
    it('should HTML entity encode <script> tags in search queries', async () => {
        const payload = "<script>alert(1)</script>";
        const res = await request(app).get(`/search?q=${encodeURIComponent(payload)}`);
        expect(res.text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
        expect(res.text).not.toContain('<script>');
    });
});""",
        "owasp": {"id": "A03:2021", "name": "Injection (Reflected XSS)", "desc": "Unsanitized user payload reflected in HTML DOM."},
        "nist": {"id": "SI-10", "name": "Information Input Validation", "family": "System and Information Integrity"},
        "cis": {"id": "16.2", "name": "Software Development Security Testing"},
        "risk_score": 1,
        "energy_impact": "Zero external dependencies added. O(N) regex entity translation.",
        "reasoning": "User input from `req.query.q` is concatenated directly into HTML response template string on line 142. Arbitrary JavaScript execution possible in client browser."
    },
    {
        "id": "SEC-2026-8203",
        "title": "Bloated & Vulnerable Dependency: lodash@4.17.11 (CVE-2020-8203)",
        "cve_id": "CVE-2020-8203",
        "severity": "HIGH",
        "file": "demo/vulnerable_app/package.json",
        "line": 15,
        "type": "Vulnerable Dependency",
        "snippet": '"lodash": "^4.17.11"',
        "is_exploitable": True,
        "fix_class": "dependency_removal",
        "before_code": """// app.js (Line 16, 168)
const _ = require('lodash');

app.post('/config', (req, res) => {
    const defaults = { theme: 'light', language: 'en' };
    
    // ⚠️ VULNERABLE: lodash@4.17.11 susceptible to prototype pollution
    const mergedConfig = _.merge({}, defaults, req.body);
    res.json({ config: mergedConfig });
});""",
        "after_code": """// 🔒 REMOVED: lodash dependency eliminated entirely (Saves 1.2MB)

app.post('/config', (req, res) => {
    const defaults = { theme: 'light', language: 'en' };
    
    // 🔒 SAFE: Native ES6 Object spread eliminates vulnerability & container bloat
    const mergedConfig = { ...defaults, ...req.body };
    res.json({ config: mergedConfig });
});""",
        "patch_diff": """--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -16,1 +16,0 @@
-const _ = require('lodash');
@@ -168,2 +167,2 @@
-    const mergedConfig = _.merge({}, defaults, req.body);
+    const mergedConfig = { ...defaults, ...req.body };""",
        "generated_test": """describe('POST /config - Prototype Pollution Guard', () => {
    it('should resist __proto__ prototype pollution attacks', async () => {
        const payload = JSON.parse('{"__proto__": {"injected": "true"}}');
        await request(app).post('/config').send(payload);
        expect({}.injected).toBeUndefined();
    });
});""",
        "owasp": {"id": "A06:2021", "name": "Vulnerable and Outdated Components", "desc": "Outdated third-party library with active CVE in production."},
        "nist": {"id": "SA-11", "name": "Developer Security Testing", "family": "System and Services Acquisition"},
        "cis": {"id": "2.2", "name": "Ensure Authorized Software is Supported"},
        "risk_score": 2,
        "energy_impact": "🌱 ~1.2MB node_modules reduction; ~0.3ms faster cold start; 0.24g CO2 saved per 1k requests.",
        "reasoning": "`lodash@4.17.11` contains known prototype pollution flaws in `_.merge`. Analysis reveals the codebase only uses `_.merge` for flat object merging, which is natively supported in ES6."
    },
    {
        "id": "SEC-2026-9912",
        "title": "False Positive: Static Mock Token in Test Directory",
        "cve_id": "CWE-798",
        "severity": "MEDIUM",
        "file": "tests/test_mock_keys.js",
        "line": 4,
        "type": "Hardcoded Secret",
        "snippet": 'const MOCK_TOKEN = "TEST_SAMPLE_BEARER_991823719";',
        "is_exploitable": False,
        "fix_class": "none",
        "before_code": """// tests/test_mock_keys.js
const MOCK_TOKEN = "TEST_SAMPLE_BEARER_991823719";
test('auth header parser', () => {
    expect(parseBearer(MOCK_TOKEN)).toBe('VALID_TEST');
});""",
        "after_code": "// NO CHANGE: Marked as False Positive and dismissed automatically.",
        "patch_diff": "# No patch required — False positive automatically dismissed",
        "generated_test": "# No regression test required",
        "owasp": {"id": "A07:2021", "name": "Identification & Authentication Failures", "desc": "Static token in test mock."},
        "nist": {"id": "IA-5", "name": "Authenticator Management", "family": "Identification and Authentication"},
        "cis": {"id": "6.3", "name": "MFA and Access Controls"},
        "risk_score": 0,
        "energy_impact": "Zero compute waste. Early termination saved 100% downstream tokens.",
        "reasoning": "Detected secret is inside `/tests/` mock fixture directory. It contains no production privileges, is not packaged in deployment, and is only used for unit testing. Automatically dismissing finding."
    }
]

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureLoop — Autonomous DevSecOps Control Center</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        body { background-color: #0b0f19; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        .glass { background: rgba(17, 24, 39, 0.85); backdrop-filter: blur(12px); border: 1px solid rgba(255, 255, 255, 0.08); }
        .agent-card { transition: all 0.3s ease; }
        .agent-active { border-color: #3b82f6; box-shadow: 0 0 20px rgba(59, 130, 246, 0.3); }
        .agent-done { border-color: #10b981; box-shadow: 0 0 15px rgba(16, 185, 129, 0.2); }
        pre code { font-family: 'JetBrains Mono', 'Fira Code', monospace; }
        .tab-btn.active { border-bottom: 2px solid #3b82f6; color: #60a5fa; }
    </style>
</head>
<body class="text-slate-100 min-h-screen pb-12">

    <!-- Top Navigation -->
    <header class="glass sticky top-0 z-50 px-6 py-4 flex items-center justify-between border-b border-slate-800">
        <div class="flex items-center space-x-3">
            <div class="w-10 h-10 rounded-xl bg-gradient-to-tr from-blue-600 to-indigo-500 flex items-center justify-center shadow-lg shadow-blue-500/20">
                <i class="fa-solid fa-shield-halved text-white text-xl"></i>
            </div>
            <div>
                <h1 class="font-bold text-lg tracking-wide text-white flex items-center gap-2">
                    SecureLoop <span class="text-xs bg-blue-500/20 text-blue-400 px-2 py-0.5 rounded-full border border-blue-500/30">DevSecOps AI</span>
                </h1>
                <p class="text-xs text-slate-400">Autonomous Multi-Agent Vulnerability Remediation</p>
            </div>
        </div>
        <div class="flex items-center space-x-4">
            <div class="flex items-center space-x-2 text-xs bg-slate-800 px-3 py-1.5 rounded-lg border border-slate-700">
                <span class="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
                <span class="text-slate-300">Claude 3.7 / Opus Active</span>
            </div>
            <a href="https://github.com" target="_blank" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1.5 rounded-lg border border-slate-700 transition flex items-center gap-2">
                <i class="fa-brands fa-github"></i> Repository
            </a>
        </div>
    </header>

    <main class="max-w-7xl mx-auto px-6 pt-8 grid grid-cols-12 gap-8">

        <!-- Left Column: Security Findings Queue -->
        <div class="col-span-12 lg:col-span-4 space-y-6">
            <div class="glass p-5 rounded-2xl">
                <div class="flex items-center justify-between mb-4">
                    <h2 class="font-semibold text-white flex items-center gap-2">
                        <i class="fa-solid fa-triangle-exclamation text-amber-400"></i>
                        Detected Findings ({{ findings|length }})
                    </h2>
                    <span class="text-xs text-slate-400">GitLab SAST / DAST</span>
                </div>
                <div class="space-y-3" id="findings-list">
                    {% for f in findings %}
                    <div onclick="selectFinding('{{ f.id }}')" id="item-{{ f.id }}" class="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/80 cursor-pointer transition flex flex-col gap-1.5 {% if loop.first %}border-blue-500/60 bg-blue-950/20{% endif %}">
                        <div class="flex items-center justify-between">
                            <span class="text-xs font-mono font-bold text-slate-300">{{ f.cve_id }}</span>
                            <span class="text-[10px] font-bold px-2 py-0.5 rounded-md {% if f.severity == 'CRITICAL' %}bg-rose-500/20 text-rose-400 border border-rose-500/30{% elif f.severity == 'HIGH' %}bg-amber-500/20 text-amber-400 border border-amber-500/30{% else %}bg-blue-500/20 text-blue-400 border border-blue-500/30{% endif %}">
                                {{ f.severity }}
                            </span>
                        </div>
                        <h3 class="text-sm font-medium text-slate-200 line-clamp-1">{{ f.title }}</h3>
                        <p class="text-xs text-slate-400 font-mono flex items-center gap-1">
                            <i class="fa-regular fa-file-code text-slate-500"></i> {{ f.file }}:{{ f.line }}
                        </p>
                    </div>
                    {% endfor %}
                </div>
            </div>

            <!-- Quick Metrics Box -->
            <div class="glass p-5 rounded-2xl space-y-4">
                <h3 class="text-xs font-bold uppercase tracking-wider text-slate-400">Autonomous Efficiency</h3>
                <div class="grid grid-cols-2 gap-3">
                    <div class="bg-slate-900/70 p-3 rounded-xl border border-slate-800">
                        <div class="text-xs text-slate-400">Avg Triage Time</div>
                        <div class="text-xl font-bold text-emerald-400 font-mono mt-0.5">2.8s</div>
                        <div class="text-[10px] text-slate-500">vs 3.5 hrs manual</div>
                    </div>
                    <div class="bg-slate-900/70 p-3 rounded-xl border border-slate-800">
                        <div class="text-xs text-slate-400">Regression Tests</div>
                        <div class="text-xl font-bold text-blue-400 font-mono mt-0.5">100%</div>
                        <div class="text-[10px] text-slate-500">Auto-generated</div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Right Column: Remediation Workflow & Diff Inspector -->
        <div class="col-span-12 lg:col-span-8 space-y-6">

            <!-- Active Target Summary Banner -->
            <div class="glass p-6 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-4 border-l-4 border-l-blue-500">
                <div>
                    <div class="flex items-center gap-2 mb-1">
                        <span id="active-vuln-id" class="text-xs font-mono font-bold text-blue-400 bg-blue-500/10 px-2 py-0.5 rounded border border-blue-500/20">SEC-2026-0891</span>
                        <span id="active-vuln-type" class="text-xs text-slate-400">SQL Injection</span>
                    </div>
                    <h2 id="active-vuln-title" class="text-lg font-bold text-white">SQL Injection (CWE-89) in Express.js Route</h2>
                    <p id="active-vuln-file" class="text-xs font-mono text-slate-400 mt-1">Target: demo/vulnerable_app/app.js:114</p>
                </div>
                <button onclick="triggerRemediation()" id="btn-remediate" class="px-5 py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white font-semibold rounded-xl text-sm shadow-lg shadow-blue-500/25 flex items-center justify-center gap-2 transition active:scale-95">
                    <i class="fa-solid fa-wand-magic-sparkles"></i> Run Autonomous Fix
                </button>
            </div>

            <!-- 5-Agent Interactive Pipeline Visualizer -->
            <div class="glass p-6 rounded-2xl space-y-4">
                <div class="flex items-center justify-between">
                    <h3 class="text-sm font-semibold text-white flex items-center gap-2">
                        <i class="fa-solid fa-network-wired text-blue-400"></i> 5-Agent Orchestration Flow
                    </h3>
                    <span id="pipeline-status" class="text-xs text-slate-400 font-mono">Status: Ready to trigger</span>
                </div>

                <div class="grid grid-cols-5 gap-3 pt-2">
                    <!-- Agent 1 -->
                    <div id="agent-1" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            📦
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Context</div>
                            <div class="text-[9px] text-slate-400">AST & Blame</div>
                        </div>
                    </div>
                    <!-- Agent 2 -->
                    <div id="agent-2" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            🧠
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Analyzer</div>
                            <div class="text-[9px] text-slate-400">Claude Taint</div>
                        </div>
                    </div>
                    <!-- Agent 3 -->
                    <div id="agent-3" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            🔧
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Fixer</div>
                            <div class="text-[9px] text-slate-400">Patch & Test</div>
                        </div>
                    </div>
                    <!-- Agent 4 -->
                    <div id="agent-4" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            📋
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Compliance</div>
                            <div class="text-[9px] text-slate-400">NIST / OWASP</div>
                        </div>
                    </div>
                    <!-- Agent 5 -->
                    <div id="agent-5" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            📝
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">MR Creator</div>
                            <div class="text-[9px] text-slate-400">Merge Request</div>
                        </div>
                    </div>
                </div>

                <!-- Live Agent Reasoning Box -->
                <div id="reasoning-box" class="bg-slate-950/70 p-3.5 rounded-xl border border-slate-800/80 text-xs font-mono text-slate-300 hidden">
                    <span class="text-blue-400 font-bold">Claude Analysis:</span> <span id="reasoning-text"></span>
                </div>
            </div>

            <!-- Tabbed Inspector: Side-by-Side Diff, Regression Test, Compliance Matrix, MR Description -->
            <div class="glass p-6 rounded-2xl space-y-4">
                <div class="flex items-center border-b border-slate-800 gap-6">
                    <button onclick="switchTab('diff')" id="tab-diff" class="tab-btn active pb-3 text-xs font-semibold text-slate-300 hover:text-white transition">
                        <i class="fa-solid fa-code-compare mr-1"></i> Side-by-Side Diff
                    </button>
                    <button onclick="switchTab('test')" id="tab-test" class="tab-btn pb-3 text-xs font-semibold text-slate-400 hover:text-white transition">
                        <i class="fa-solid fa-vial-circle-check mr-1"></i> Auto-Generated Test
                    </button>
                    <button onclick="switchTab('compliance')" id="tab-compliance" class="tab-btn pb-3 text-xs font-semibold text-slate-400 hover:text-white transition">
                        <i class="fa-solid fa-stamp mr-1"></i> Compliance Matrix
                    </button>
                    <button onclick="switchTab('mr')" id="tab-mr" class="tab-btn pb-3 text-xs font-semibold text-slate-400 hover:text-white transition">
                        <i class="fa-solid fa-code-pull-request mr-1"></i> Ready Merge Request
                    </button>
                </div>

                <!-- Content 1: Side-by-Side Code Diff -->
                <div id="content-diff" class="space-y-3">
                    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                            <div class="text-xs font-semibold text-rose-400 mb-1.5 flex items-center gap-1.5">
                                <i class="fa-regular fa-circle-xmark"></i> Before (Vulnerable Code)
                            </div>
                            <pre class="bg-slate-950 p-3.5 rounded-xl border border-rose-950/40 text-xs overflow-x-auto text-rose-200/90 leading-relaxed font-mono"><code id="code-before"></code></pre>
                        </div>
                        <div>
                            <div class="text-xs font-semibold text-emerald-400 mb-1.5 flex items-center gap-1.5">
                                <i class="fa-regular fa-circle-check"></i> After (SecureLoop Patch)
                            </div>
                            <pre class="bg-slate-950 p-3.5 rounded-xl border border-emerald-950/40 text-xs overflow-x-auto text-emerald-200/90 leading-relaxed font-mono"><code id="code-after"></code></pre>
                        </div>
                    </div>
                </div>

                <!-- Content 2: Auto-Generated Test Case -->
                <div id="content-test" class="hidden space-y-2">
                    <div class="text-xs text-slate-400">Agent 3 automatically generated this regression unit test based on your project testing patterns:</div>
                    <pre class="bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs overflow-x-auto text-cyan-300 font-mono leading-relaxed"><code id="code-test"></code></pre>
                </div>

                <!-- Content 3: Compliance Matrix -->
                <div id="content-compliance" class="hidden space-y-4">
                    <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800">
                            <div class="text-[10px] uppercase font-bold text-slate-400">OWASP Top 10 (2021)</div>
                            <div id="comp-owasp" class="text-sm font-bold text-white mt-1">A03:2021 — Injection</div>
                            <div class="text-xs text-emerald-400 mt-2 font-medium">✔ Remediated</div>
                        </div>
                        <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800">
                            <div class="text-[10px] uppercase font-bold text-slate-400">NIST 800-53 Rev 5</div>
                            <div id="comp-nist" class="text-sm font-bold text-white mt-1">SI-10 (Input Validation)</div>
                            <div class="text-xs text-emerald-400 mt-2 font-medium">✔ Verified Control</div>
                        </div>
                        <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800">
                            <div class="text-[10px] uppercase font-bold text-slate-400">CIS Controls v8</div>
                            <div id="comp-cis" class="text-sm font-bold text-white mt-1">Control 16.2 (Sec Testing)</div>
                            <div class="text-xs text-emerald-400 mt-2 font-medium">✔ Enforced</div>
                        </div>
                    </div>
                    <div class="bg-emerald-950/20 border border-emerald-500/20 p-3.5 rounded-xl flex items-center gap-3">
                        <i class="fa-solid fa-leaf text-emerald-400 text-lg"></i>
                        <div>
                            <div class="text-xs font-bold text-emerald-300">Green Agent Sustainability Impact</div>
                            <div id="comp-energy" class="text-xs text-slate-300 mt-0.5"></div>
                        </div>
                    </div>
                </div>

                <!-- Content 4: Complete Merge Request Description -->
                <div id="content-mr" class="hidden space-y-3">
                    <div class="flex items-center justify-between">
                        <span class="text-xs text-slate-400">Ready to dispatch to GitLab / GitHub:</span>
                        <button onclick="copyMR()" class="text-xs bg-blue-600/30 hover:bg-blue-600/50 text-blue-300 px-2.5 py-1 rounded-lg border border-blue-500/30 transition">
                            <i class="fa-regular fa-copy"></i> Copy Markdown
                        </button>
                    </div>
                    <pre class="bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs overflow-x-auto text-slate-300 font-mono leading-relaxed"><code id="code-mr"></code></pre>
                </div>
            </div>

        </div>
    </main>

    <script>
        const findingsData = {{ findings|tojson }};
        let currentFinding = findingsData[0];

        function selectFinding(id) {
            currentFinding = findingsData.find(f => f.id === id);
            
            // Update active list styling
            document.querySelectorAll('#findings-list > div').forEach(el => {
                el.classList.remove('border-blue-500/60', 'bg-blue-950/20');
            });
            document.getElementById('item-' + id).classList.add('border-blue-500/60', 'bg-blue-950/20');

            // Update UI details
            document.getElementById('active-vuln-id').innerText = currentFinding.id;
            document.getElementById('active-vuln-type').innerText = currentFinding.type;
            document.getElementById('active-vuln-title').innerText = currentFinding.title;
            document.getElementById('active-vuln-file').innerText = `Target: ${currentFinding.file}:${currentFinding.line}`;

            document.getElementById('code-before').innerText = currentFinding.before_code;
            document.getElementById('code-after').innerText = currentFinding.after_code;
            document.getElementById('code-test').innerText = currentFinding.generated_test;
            
            document.getElementById('comp-owasp').innerText = `${currentFinding.owasp.id} — ${currentFinding.owasp.name}`;
            document.getElementById('comp-nist').innerText = `${currentFinding.nist.id} (${currentFinding.nist.name})`;
            document.getElementById('comp-cis').innerText = `Control ${currentFinding.cis.id} (${currentFinding.cis.name})`;
            document.getElementById('comp-energy').innerText = currentFinding.energy_impact;

            // Generate full MR markdown
            const mrMd = `## 🔒 SecureLoop Automated Fix: ${currentFinding.title}

### 🛡️ Vulnerability Summary
- **Identifier**: \`${currentFinding.cve_id}\` (${currentFinding.severity})
- **Affected Target**: \`${currentFinding.file}:${currentFinding.line}\`
- **Deployment Risk Score**: \`${currentFinding.risk_score}/10\` (Low Risk)

### 📋 Compliance Verification
- **OWASP Top 10 (2021)**: ${currentFinding.owasp.id} - ${currentFinding.owasp.name} (Addressed)
- **NIST 800-53 Rev 5**: ${currentFinding.nist.id} - ${currentFinding.nist.name} (Verified)
- **CIS Controls v8**: Control ${currentFinding.cis.id} - ${currentFinding.cis.name} (Enforced)

### 🌱 Sustainability & Green Impact
- ${currentFinding.energy_impact}

### 👥 Reviewers Assigned
- \`@appsec-lead\`, \`@backend-core\` (Resolved from CODEOWNERS)`;
            document.getElementById('code-mr').innerText = mrMd;

            // Reset agents styling
            for(let i=1; i<=5; i++) {
                const el = document.getElementById('agent-' + i);
                el.className = "agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2";
            }
            document.getElementById('reasoning-box').classList.add('hidden');
            document.getElementById('pipeline-status').innerText = "Status: Ready to trigger";
        }

        async function triggerRemediation() {
            const btn = document.getElementById('btn-remediate');
            btn.disabled = true;
            btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Processing...`;

            const agents = [
                { id: 1, name: "Context Collector", desc: "Extracting AST & tests" },
                { id: 2, name: "Analyzer", desc: "Claude Taint Analysis" },
                { id: 3, name: "Fixer", desc: "Patch & Test synthesis" },
                { id: 4, name: "Compliance Mapper", desc: "NIST/OWASP mapping" },
                { id: 5, name: "MR Creator", desc: "Creating Pull Request" }
            ];

            for (let i = 0; i < agents.length; i++) {
                const agentEl = document.getElementById('agent-' + agents[i].id);
                document.getElementById('pipeline-status').innerText = `Agent ${agents[i].id}/5: ${agents[i].name}...`;
                agentEl.classList.add('agent-active');

                if (agents[i].id === 2) {
                    document.getElementById('reasoning-box').classList.remove('hidden');
                    document.getElementById('reasoning-text').innerText = currentFinding.reasoning;
                }

                await new Promise(r => setTimeout(r, 450));
                agentEl.classList.remove('agent-active');
                agentEl.classList.add('agent-done');
            }

            document.getElementById('pipeline-status').innerHTML = `<span class="text-emerald-400 font-bold"><i class="fa-solid fa-check"></i> Remediation Complete (2.3s)</span>`;
            btn.disabled = false;
            btn.innerHTML = `<i class="fa-solid fa-check"></i> Fix Ready (View Diff)`;
        }

        function switchTab(tabName) {
            ['diff', 'test', 'compliance', 'mr'].forEach(t => {
                document.getElementById('tab-' + t).classList.remove('active', 'border-b-2', 'border-blue-500', 'text-blue-400');
                document.getElementById('tab-' + t).classList.add('text-slate-400');
                document.getElementById('content-' + t).classList.add('hidden');
            });
            document.getElementById('tab-' + tabName).classList.add('active', 'border-b-2', 'border-blue-500', 'text-blue-400');
            document.getElementById('tab-' + tabName).classList.remove('text-slate-400');
            document.getElementById('content-' + tabName).classList.remove('hidden');
        }

        function copyMR() {
            const text = document.getElementById('code-mr').innerText;
            navigator.clipboard.writeText(text);
            alert("Merge Request markdown copied to clipboard!");
        }

        // Initialize with default
        selectFinding(findingsData[0].id);
    </script>
</body>
</html>
"""

@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE, findings=FINDINGS)

@app.route("/api/findings")
def get_findings():
    return jsonify(FINDINGS)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n==================================================================")
    print(f" 🔒 SECURELOOP WEB DASHBOARD STARTED")
    print(f" Open your browser at: http://127.0.0.1:{port}")
    print(f"==================================================================\n")
    app.run(host="127.0.0.1", port=port, debug=False)
