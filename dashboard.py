#!/usr/bin/env python3
"""
SecureLoop — Web Demo

A local web page that steps through four sample findings. The run is simulated:
see demo/scenarios.py for what is sample data and what is computed.

Run:
  python dashboard.py
Open:
  http://127.0.0.1:5000
"""

import os

from flask import Flask, jsonify, render_template_string

from demo.scenarios import DISCLAIMER, load_scenarios

app = Flask(__name__)

FINDINGS = load_scenarios()

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureLoop — Demo</title>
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
                    SecureLoop <span class="text-xs bg-blue-500/20 text-blue-400 px-2 py-0.5 rounded-full border border-blue-500/30">Demo</span>
                </h1>
                <p class="text-xs text-slate-400">From a security finding to a merge request for review</p>
            </div>
        </div>
        <div class="flex items-center space-x-4">
            <div class="flex items-center space-x-2 text-xs bg-slate-800 px-3 py-1.5 rounded-lg border border-slate-700">
                <span class="w-2 h-2 rounded-full bg-amber-400"></span>
                <span class="text-slate-300">Simulated run, sample data</span>
            </div>
            <a href="https://github.com/MouadAH2003/SecureLoop" target="_blank" rel="noopener" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1.5 rounded-lg border border-slate-700 transition flex items-center gap-2">
                <i class="fa-brands fa-github"></i> Repository
            </a>
        </div>
    </header>

    <div class="bg-amber-500/10 border-b border-amber-500/30 text-amber-200 text-sm text-center px-6 py-2">{{ disclaimer }}</div>

    <main class="max-w-7xl mx-auto px-6 pt-8 grid grid-cols-12 gap-8">

        <!-- Left Column: Security Findings Queue -->
        <div class="col-span-12 lg:col-span-4 space-y-6">
            <div class="glass p-5 rounded-2xl">
                <div class="flex items-center justify-between mb-4">
                    <h2 class="font-semibold text-white flex items-center gap-2">
                        <i class="fa-solid fa-triangle-exclamation text-amber-400"></i>
                        Sample Findings ({{ findings|length }})
                    </h2>
                    
                </div>
                <div class="space-y-3" id="findings-list">
                    {% for f in findings %}
                    <div onclick="selectFinding('{{ f.id }}')" id="item-{{ f.id }}" class="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/80 cursor-pointer transition flex flex-col gap-1.5 {% if loop.first %}border-blue-500/60 bg-blue-950/20{% endif %}">
                        <div class="flex items-center justify-between">
                            <span class="text-xs font-mono font-bold text-slate-300">{{ f.analysis.cve_id }}</span>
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

            <!-- What is real in this demo -->
            <div class="glass p-5 rounded-2xl space-y-3 text-xs text-slate-300">
                <h3 class="font-bold uppercase tracking-wider text-slate-400">What is real here</h3>
                <p><span class="font-semibold text-amber-300">Sample data:</span> the findings, the Analyzer's reasoning, and the Fixer's edits and tests.</p>
                <p><span class="font-semibold text-emerald-300">Computed by the Python code:</span> the diff against the demo app, the compliance mapping, the risk score and the dependency score.</p>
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
                    <i class="fa-solid fa-play"></i> Play simulation
                </button>
            </div>

            <!-- 5-Agent Interactive Pipeline Visualizer -->
            <div class="glass p-6 rounded-2xl space-y-4">
                <div class="flex items-center justify-between">
                    <h3 class="text-sm font-semibold text-white flex items-center gap-2">
                        <i class="fa-solid fa-network-wired text-blue-400"></i> The 5 agents
                    </h3>
                    <span id="pipeline-status" class="text-xs text-slate-400 font-mono">Ready</span>
                </div>

                <div class="grid grid-cols-5 gap-3 pt-2">
                    <!-- Agent 1 -->
                    <div id="agent-1" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            📦
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Context</div>
                            <div class="text-[9px] text-slate-400">Sample finding</div>
                        </div>
                    </div>
                    <!-- Agent 2 -->
                    <div id="agent-2" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            🧠
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Analyzer</div>
                            <div class="text-[9px] text-slate-400">Sample answer</div>
                        </div>
                    </div>
                    <!-- Agent 3 -->
                    <div id="agent-3" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            🔧
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Fixer</div>
                            <div class="text-[9px] text-slate-400">Sample answer</div>
                        </div>
                    </div>
                    <!-- Agent 4 -->
                    <div id="agent-4" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            📋
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">Compliance</div>
                            <div class="text-[9px] text-slate-400">Computed</div>
                        </div>
                    </div>
                    <!-- Agent 5 -->
                    <div id="agent-5" class="agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 text-slate-300 flex items-center justify-center text-sm font-bold icon-box">
                            📝
                        </div>
                        <div>
                            <div class="text-[11px] font-bold text-white">MR Creator</div>
                            <div class="text-[9px] text-slate-400">Computed scores</div>
                        </div>
                    </div>
                </div>

                <!-- Analyzer reasoning (sample data) -->
                <div id="reasoning-box" class="bg-slate-950/70 p-3.5 rounded-xl border border-slate-800/80 text-xs font-mono text-slate-300 hidden">
                    <span class="text-blue-400 font-bold">Analyzer (sample answer):</span> <span id="reasoning-text"></span>
                </div>
            </div>

            <!-- Tabbed Inspector: Side-by-Side Diff, Regression Test, Compliance Matrix, MR Description -->
            <div class="glass p-6 rounded-2xl space-y-4">
                <div class="flex items-center border-b border-slate-800 gap-6">
                    <button onclick="switchTab('diff')" id="tab-diff" class="tab-btn active pb-3 text-xs font-semibold text-slate-300 hover:text-white transition">
                        <i class="fa-solid fa-code-compare mr-1"></i> Before and After
                    </button>
                    <button onclick="switchTab('test')" id="tab-test" class="tab-btn pb-3 text-xs font-semibold text-slate-400 hover:text-white transition">
                        <i class="fa-solid fa-vial-circle-check mr-1"></i> Regression Test
                    </button>
                    <button onclick="switchTab('compliance')" id="tab-compliance" class="tab-btn pb-3 text-xs font-semibold text-slate-400 hover:text-white transition">
                        <i class="fa-solid fa-stamp mr-1"></i> Compliance
                    </button>
                    <button onclick="switchTab('mr')" id="tab-mr" class="tab-btn pb-3 text-xs font-semibold text-slate-400 hover:text-white transition">
                        <i class="fa-solid fa-code-pull-request mr-1"></i> Merge Request
                    </button>
                </div>

                <!-- Content 1: Side-by-Side Code Diff -->
                <div id="content-diff" class="space-y-3">
                    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                            <div class="text-xs font-semibold text-rose-400 mb-1.5 flex items-center gap-1.5">
                                <i class="fa-regular fa-circle-xmark"></i> Before
                            </div>
                            <pre class="bg-slate-950 p-3.5 rounded-xl border border-rose-950/40 text-xs overflow-x-auto text-rose-200/90 leading-relaxed font-mono"><code id="code-before"></code></pre>
                        </div>
                        <div>
                            <div class="text-xs font-semibold text-emerald-400 mb-1.5 flex items-center gap-1.5">
                                <i class="fa-regular fa-circle-check"></i> After the sample fix
                            </div>
                            <pre class="bg-slate-950 p-3.5 rounded-xl border border-emerald-950/40 text-xs overflow-x-auto text-emerald-200/90 leading-relaxed font-mono"><code id="code-after"></code></pre>
                        </div>
                    </div>
                </div>

                <!-- Content 2: Auto-Generated Test Case -->
                <div id="content-test" class="hidden space-y-2">
                    <div class="text-xs text-slate-400">Sample of the regression test the Fixer is asked to write:</div>
                    <pre class="bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs overflow-x-auto text-cyan-300 font-mono leading-relaxed"><code id="code-test"></code></pre>
                </div>

                <!-- Content 3: Compliance Matrix -->
                <div id="content-compliance" class="hidden space-y-4">
                    <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800">
                            <div class="text-[10px] uppercase font-bold text-slate-400">OWASP Top 10 (2021)</div>
                            <div id="comp-owasp" class="text-sm font-bold text-white mt-1">A03:2021 — Injection</div>
                            <div class="text-xs text-slate-400 mt-2 font-medium">Related control</div>
                        </div>
                        <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800">
                            <div class="text-[10px] uppercase font-bold text-slate-400">NIST 800-53 Rev 5</div>
                            <div id="comp-nist" class="text-sm font-bold text-white mt-1">SI-10 (Input Validation)</div>
                            <div class="text-xs text-slate-400 mt-2 font-medium">Related control</div>
                        </div>
                        <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800">
                            <div class="text-[10px] uppercase font-bold text-slate-400">CIS Controls v8</div>
                            <div id="comp-cis" class="text-sm font-bold text-white mt-1">Control 16.2 (Sec Testing)</div>
                            <div class="text-xs text-slate-400 mt-2 font-medium">Related control</div>
                        </div>
                    </div>
                    <div class="bg-emerald-950/20 border border-emerald-500/20 p-3.5 rounded-xl flex items-center gap-3">
                        <i class="fa-solid fa-leaf text-emerald-400 text-lg"></i>
                        <div>
                            <div class="text-xs font-bold text-emerald-300">Dependency health</div>
                            <div id="comp-energy" class="text-xs text-slate-300 mt-0.5"></div>
                        </div>
                    </div>
                </div>

                <!-- Content 4: Complete Merge Request Description -->
                <div id="content-mr" class="hidden space-y-3">
                    <div class="flex items-center justify-between">
                        <span class="text-xs text-slate-400">Description the merge request would have:</span>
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

            const fixed = currentFinding.is_exploitable;
            const noFix = "Not exploitable, so the flow stops after the Analyzer and makes no change.";
            document.getElementById('code-before').innerText = currentFinding.before_code;
            document.getElementById('code-after').innerText = fixed ? currentFinding.after_code : noFix;
            document.getElementById('code-test').innerText = fixed ? currentFinding.generated_test : noFix;
            document.getElementById('code-mr').innerText = fixed ? currentFinding.mr_description : noFix;

            const map = fixed ? currentFinding.compliance.compliance_mappings : null;
            document.getElementById('comp-owasp').innerText = map ? map.owasp_top10.category_name : "Not mapped";
            document.getElementById('comp-nist').innerText = map ? `${map.nist_800_53.control_id} (${map.nist_800_53.control_name})` : "Not mapped";
            document.getElementById('comp-cis').innerText = map ? `${map.cis_controls.control_id} (${map.cis_controls.control_name})` : "Not mapped";
            document.getElementById('comp-energy').innerText = fixed ? currentFinding.dependency_health : noFix;

            // Reset agents styling
            for(let i=1; i<=5; i++) {
                const el = document.getElementById('agent-' + i);
                el.className = "agent-card bg-slate-900/80 p-3 rounded-xl border border-slate-800 flex flex-col items-center text-center gap-2";
            }
            document.getElementById('reasoning-box').classList.add('hidden');
            document.getElementById('btn-remediate').innerHTML = `<i class="fa-solid fa-play"></i> Play simulation`;
            document.getElementById('pipeline-status').innerText = "Ready";
        }

        async function triggerRemediation() {
            const btn = document.getElementById('btn-remediate');
            btn.disabled = true;
            btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Playing...`;

            // The page keeps the finding it started with, even if another one is clicked.
            const finding = currentFinding;
            const names = ["Context Collector", "Analyzer", "Fixer", "Compliance Mapper", "MR Creator"];
            // The flow stops after the Analyzer when a finding is not exploitable.
            const agents = names
                .slice(0, finding.is_exploitable ? 5 : 2)
                .map((name, index) => ({ id: index + 1, name }));

            for (let i = 0; i < agents.length; i++) {
                const agentEl = document.getElementById('agent-' + agents[i].id);
                document.getElementById('pipeline-status').innerText = `Agent ${agents[i].id}/5: ${agents[i].name}...`;
                agentEl.classList.add('agent-active');

                if (agents[i].id === 2) {
                    document.getElementById('reasoning-box').classList.remove('hidden');
                    document.getElementById('reasoning-text').innerText = finding.analysis.exploitability_reasoning;
                }

                await new Promise(r => setTimeout(r, 450));
                if (currentFinding !== finding) break;
                agentEl.classList.remove('agent-active');
                agentEl.classList.add('agent-done');
            }

            btn.disabled = false;
            if (currentFinding !== finding) {
                selectFinding(currentFinding.id);
                return;
            }
            document.getElementById('pipeline-status').innerText = finding.is_exploitable
                ? "Simulation complete"
                : "Stopped after the Analyzer: not exploitable";
            btn.innerHTML = `<i class="fa-solid fa-rotate-right"></i> Play again`;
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
    return render_template_string(
        HTML_TEMPLATE, findings=FINDINGS, disclaimer=DISCLAIMER
    )


@app.route("/api/findings")
def get_findings():
    return jsonify(FINDINGS)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"SecureLoop demo: http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
