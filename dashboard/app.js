/* ═══════════════════════════════════════════════════════════════════════
   Argus Dashboard — Client-side Application with WebSockets & Triggers
   ═══════════════════════════════════════════════════════════════════════ */

const API = window.location.origin;
const WS_URL = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws/live-stream`;

// ─── State ───
let currentPage  = 'overview';
let selectedScan = null;
let socket       = null;

// ─── DOM Helpers ───
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

// ─── API Calls ───
async function api(path, options = {}) {
    try {
        const res = await fetch(`${API}${path}`, options);
        if (!res.ok) {
            const err = await res.json().catch(() => ({ detail: res.statusText }));
            logConsole(`❌ API Error (${path}): ${err.detail || res.statusText}`);
            return null;
        }
        return await res.json();
    } catch (e) {
        logConsole(`❌ Network Error (${path}): ${e.message}`);
        return null;
    }
}

// ─── Init ───
// ─── Init ───
document.addEventListener('DOMContentLoaded', async () => {
    setupNavigation();
    setupModals();
    setupTriggers();
    setupConsoleToggle();
    connectWebSocket();
    await checkApiStatus();
    await loadScans();
    await refreshData();

    $('#refreshBtn').addEventListener('click', async () => {
        const btn = $('#refreshBtn');
        btn.disabled = true;
        const origText = btn.textContent;
        btn.textContent = '🔄 Refreshing...';
        logConsole("🔄 Refreshing dashboard data...");
        try {
            await loadScans();
            await refreshData();
            logConsole("✅ Dashboard data refreshed successfully.");
        } finally {
            btn.textContent = origText;
            btn.disabled = false;
        }
    });

    $('#deleteScanBtn').addEventListener('click', async () => {
        if (!selectedScan) {
            alert("Please select a Scan ID to delete.");
            return;
        }
        await deleteScanHandler(selectedScan);
    });

    $('#scanIdSelect').addEventListener('change', (e) => {
        selectedScan = e.target.value || null;
        refreshData();
    });
});

// ─── Navigation ───
function setupNavigation() {
    $$('.nav-item').forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            const page = item.dataset.page;
            navigateTo(page);
        });
    });
}

function navigateTo(page) {
    currentPage = page;

    $$('.nav-item').forEach(n => n.classList.remove('active'));
    $(`.nav-item[data-page="${page}"]`).classList.add('active');

    $$('.page').forEach(p => p.classList.remove('active'));
    $(`#page-${page}`).classList.add('active');

    const titles = {
        overview:      ['Overview',          'Security posture at a glance'],
        scans:         ['Scans',             'All scan history'],
        findings:      ['Findings',          'Detected vulnerabilities'],
        analyses:      ['LLM Analyses',      'AI reasoning results'],
        verifications: ['Verifications',     'Exploit verification results'],
        fixes:         ['Fix Patches',       'Auto-generated security fixes'],
    };

    const [title, subtitle] = titles[page] || ['Argus', ''];
    $('#pageTitle').textContent = title;
    $('#pageSubtitle').textContent = subtitle;
}

// ─── API & WebSocket Status ───
async function checkApiStatus() {
    const data = await api('/health');
    const el = $('#apiStatus');
    if (data && data.status === 'ok') {
        el.className = 'api-status connected';
        el.querySelector('.status-text').textContent = 'API Connected';
    } else {
        el.className = 'api-status error';
        el.querySelector('.status-text').textContent = 'API Offline';
    }
}

function connectWebSocket() {
    const el = $('#wsStatus');
    try {
        socket = new WebSocket(WS_URL);

        socket.onopen = () => {
            el.className = 'ws-status connected';
            el.querySelector('.status-text').textContent = 'WS Stream Active';
            logConsole("⚡ Real-time WebSocket event stream connected.");
        };

        socket.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                handleWsMessage(data);
            } catch (e) {
                logConsole(`[WS RAW]: ${event.data}`);
            }
        };

        socket.onclose = () => {
            el.className = 'ws-status error';
            el.querySelector('.status-text').textContent = 'WS Disconnected';
            // Reconnect after 3 seconds
            setTimeout(connectWebSocket, 3000);
        };

        socket.onerror = () => {
            el.className = 'ws-status error';
            el.querySelector('.status-text').textContent = 'WS Error';
        };
    } catch (e) {
        console.error("WS Connect error:", e);
    }
}

function handleWsMessage(msg) {
    if (msg.type === 'system') {
        logConsole(`[SYSTEM]: ${msg.message}`);
    } else if (msg.type === 'scan') {
        const ev = msg.data.event;
        if (ev === 'scan_started') {
            logConsole(`🚀 [SCAN]: Scan started for repository: ${msg.data.repo_path || 'unknown'}`);
        } else if (ev === 'scan_completed') {
            logConsole(`✅ [SCAN]: Scan #${msg.data.scan_id} completed! ${msg.data.total_findings} findings detected.`);
            loadScans().then(() => refreshData());
        } else if (ev === 'scan_failed') {
            logConsole(`❌ [SCAN]: Scan failed for ${msg.data.repo_path || 'repository'}: ${msg.data.error || 'Unknown error'}`);
        } else {
            logConsole(`🔍 [SCAN]: ${ev} ${msg.data.scan_id ? '— Scan #' + msg.data.scan_id : ''}`);
            loadScans().then(() => refreshData());
        }
    } else if (msg.type === 'analysis') {
        logConsole(`🧠 [REASONING]: Analysis completed for Scan #${msg.data.scan_id} (${msg.data.provider}) — True Positives: ${msg.data.true_positives}, Avg Score: ${msg.data.avg_score.toFixed(2)}`);
        refreshData();
    } else if (msg.type === 'verification') {
        logConsole(`🧪 [SANDBOX]: Verification completed for Scan #${msg.data.scan_id} — Confirmed: ${msg.data.confirmed}`);
        refreshData();
    } else if (msg.type === 'fix') {
        logConsole(`🛠️ [FIX AGENT]: Fix pipeline completed for Scan #${msg.data.scan_id} — Fixes Applied: ${msg.data.fixes_applied}`);
        refreshData();
    }
}

// ─── Delete Scan Handler ───
async function deleteScanHandler(scanId, event) {
    if (event) event.stopPropagation();
    if (!confirm(`Are you sure you want to delete Scan #${scanId} and all associated findings, patches, and cloned repositories?`)) {
        return;
    }

    logConsole(`🗑️ Deleting Scan #${scanId} and cleaning up cloned repository...`);
    const res = await api(`/scans/${scanId}`, { method: 'DELETE' });
    if (res && res.status === 'deleted') {
        logConsole(`✅ Scan #${scanId} and associated repository files deleted successfully.`);
        if (selectedScan == scanId) {
            selectedScan = null;
        }
        await loadScans();
        await refreshData();
    } else {
        logConsole(`❌ Failed to delete Scan #${scanId}.`);
    }
}
window.deleteScanHandler = deleteScanHandler;

// ─── Load Scans into Dropdown ───
async function loadScans() {
    const data = await api('/scans');
    const select = $('#scanIdSelect');
    select.innerHTML = '<option value="">Select Scan</option>';

    if (data && data.scans && data.scans.length > 0) {
        data.scans.forEach(s => {
            const opt = document.createElement('option');
            opt.value = s.id;
            opt.textContent = `#${s.id} — ${truncate(s.repo_path || 'unknown', 30)}`;
            select.appendChild(opt);
        });

        const scanExists = data.scans.some(s => s.id == selectedScan);
        if (!selectedScan || !scanExists) {
            selectedScan = data.scans[0].id;
        }
        select.value = selectedScan;
    } else {
        selectedScan = null;
        select.value = "";
    }
}

// ─── Live Console Log Helper ───
function logConsole(text) {
    const out = $('#consoleOutput');
    const time = new Date().toLocaleTimeString('en-US', { hour12: false });
    out.textContent += `\n[${time}] ${text}`;
    const body = $('#consoleBody');
    body.scrollTop = body.scrollHeight;
}

function setupConsoleToggle() {
    $('#consoleHeader').addEventListener('click', () => {
        const consoleEl = $('#liveConsole');
        consoleEl.classList.toggle('collapsed');
        $('#consoleToggleBtn').textContent = consoleEl.classList.contains('collapsed') ? '▲' : '▼';
    });
}

// ─── Interactive Triggers ───
function setupTriggers() {
    // New Scan Modal
    $('#openNewScanModalBtn').addEventListener('click', () => {
        $('#newScanModal').classList.add('open');
    });
    $('#newScanModalClose').addEventListener('click', () => {
        $('#newScanModal').classList.remove('open');
    });

    // Form Submit (New Scan)
    $('#newScanForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const repoPath = $('#repoPathInput').value.trim();
        const rulesDir = $('#rulesDirInput').value.trim() || undefined;

        if (!repoPath) return;

        $('#newScanModal').classList.remove('open');
        logConsole(`🚀 Triggering new Semgrep scan on repository: ${repoPath}...`);

        const triggerBtn = $('#openNewScanModalBtn');
        const origText = triggerBtn.textContent;
        triggerBtn.disabled = true;
        triggerBtn.textContent = '🔄 Scanning...';

        try {
            const res = await api('/scans', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ repo_path: repoPath, rules_dir: rulesDir })
            });

            if (res && res.id) {
                logConsole(`✅ Scan #${res.id} completed! ${res.total_findings} findings detected.`);
                await loadScans();
                selectedScan = res.id;
                $('#scanIdSelect').value = selectedScan;
                await refreshData();
            } else {
                logConsole(`❌ Scan failed or returned an error for: ${repoPath}`);
            }
        } catch (err) {
            logConsole(`❌ Network/Scan Error: ${err.message}`);
        } finally {
            triggerBtn.disabled = false;
            triggerBtn.textContent = origText;
        }
    });

    // Analyze Trigger
    $('#triggerAnalyzeBtn').addEventListener('click', async () => {
        if (!selectedScan) {
            alert("Please select a Scan ID first.");
            return;
        }
        const provider = $('#providerSelect').value || 'groq';
        logConsole(`⚡ Triggering LLM reasoning analysis for Scan #${selectedScan} using provider [${provider}]...`);
        const res = await api(`/scans/${selectedScan}/analyze`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ provider: provider })
        });
        if (res) {
            logConsole(`🧠 LLM Reasoning Analysis finished for Scan #${selectedScan}! Analyzed: ${res.total_analyzed}, True Positives: ${res.true_positives}`);
            await refreshData();
        }
    });

    // Verify Trigger
    $('#triggerVerifyBtn').addEventListener('click', async () => {
        if (!selectedScan) {
            alert("Please select a Scan ID first.");
            return;
        }
        logConsole(`🧪 Triggering sandbox exploit verification for Scan #${selectedScan}...`);
        const res = await api(`/scans/${selectedScan}/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        if (res) {
            logConsole(`🧪 Sandbox Exploit Verification finished for Scan #${selectedScan}! Confirmed: ${res.confirmed}`);
            await refreshData();
        }
    });

    // Fix Trigger
    $('#triggerFixBtn').addEventListener('click', async () => {
        if (!selectedScan) {
            alert("Please select a Scan ID first.");
            return;
        }
        const provider = $('#providerSelect').value || 'groq';
        logConsole(`🛠️ Triggering Fix Generator agent for Scan #${selectedScan} using provider [${provider}]...`);
        const res = await api(`/scans/${selectedScan}/fix`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ provider: provider, push: true })
        });
        if (res) {
            logConsole(`🛠️ Fix Generator finished for Scan #${selectedScan}! Fixes Applied: ${res.fixes_applied}`);
            await refreshData();
        }
    });
}

// ─── Load Scans into Dropdown ───
async function loadScans() {
    const data = await api('/scans');
    const select = $('#scanIdSelect');
    select.innerHTML = '<option value="">All Scans</option>';

    if (data && data.scans && data.scans.length > 0) {
        data.scans.forEach(s => {
            const opt = document.createElement('option');
            opt.value = s.id;
            opt.textContent = `#${s.id} — ${truncate(s.repo_path || 'unknown', 30)}`;
            select.appendChild(opt);
        });
        if (!selectedScan) {
            selectedScan = data.scans[0].id;
            select.value = selectedScan;
        }
    }
}

// ─── Refresh All Data ───
async function refreshData() {
    await Promise.all([
        loadOverview(),
        loadScansTable(),
        loadFindings(),
        loadAnalyses(),
        loadVerifications(),
        loadFixes(),
    ]);
}

// ─── Overview ───
async function loadOverview() {
    const scans = await api('/scans');
    const scanCount = scans?.scans?.length || 0;
    $('#statScans').textContent = scanCount;

    const tbody = $('#recentScansTable tbody');
    tbody.innerHTML = '';

    if (scans?.scans) {
        scans.scans.slice(0, 5).forEach(s => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>#${s.id}</strong></td>
                <td>${truncate(s.repo_path || '—', 40)}</td>
                <td>${s.total_findings ?? '—'}</td>
                <td>${formatDate(s.started_at)}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    if (!selectedScan) {
        $('#statFindings').textContent = '—';
        $('#statConfirmed').textContent = '—';
        $('#statFixes').textContent = '—';
        return;
    }

    const findings = await api(`/scans/${selectedScan}/findings`);
    const findingsCount = findings?.findings?.length || 0;
    $('#statFindings').textContent = findingsCount;

    updateSeverityBars(findings?.findings || []);

    const analyses = await api(`/scans/${selectedScan}/analyses`);
    const analysesCount = analyses?.analyses?.length || 0;

    const verifs = await api(`/scans/${selectedScan}/verifications`);
    const verifsData = verifs?.verifications || [];
    const confirmedCount = verifsData.filter(v => v.status === 'EXPLOIT_CONFIRMED').length;
    $('#statConfirmed').textContent = confirmedCount;

    const fixes = await api(`/scans/${selectedScan}/fixes`);
    const fixesData = fixes?.fixes || [];
    const appliedCount = fixesData.filter(f => f.status === 'FIX_APPLIED' || f.status === 'FIX_GENERATED').length;
    $('#statFixes').textContent = appliedCount;

    updatePipeline(findingsCount, analysesCount, verifsData.length, fixesData.length);
}

function updateSeverityBars(findings) {
    const counts = { ERROR: 0, WARNING: 0, INFO: 0 };
    findings.forEach(f => {
        const sev = (f.severity || 'INFO').toUpperCase();
        if (counts[sev] !== undefined) counts[sev]++;
        else counts.INFO++;
    });

    const total = Math.max(findings.length, 1);
    const bars = $('#severityBars');
    const rows = bars.querySelectorAll('.severity-row');

    ['ERROR', 'WARNING', 'INFO'].forEach((sev, i) => {
        const row = rows[i];
        const pct = (counts[sev] / total) * 100;
        row.querySelector('.sev-bar').style.width = `${pct}%`;
        row.querySelector('.sev-count').textContent = counts[sev];
    });
}

function updatePipeline(findings, analyses, verifs, fixes) {
    const steps = [
        ['pStep1', findings > 0],
        ['pStep2', analyses > 0],
        ['pStep3', verifs > 0],
        ['pStep4', fixes > 0],
    ];

    let lastDone = -1;
    steps.forEach(([id, done], i) => {
        const el = $(`#${id}`);
        el.classList.remove('done', 'active');
        if (done) {
            el.classList.add('done');
            lastDone = i;
        }
    });

    if (lastDone < steps.length - 1) {
        $(`#${steps[lastDone + 1][0]}`).classList.add('active');
    }
}

// ─── Scans Table ───
async function loadScansTable() {
    const data = await api('/scans');
    const tbody = $('#scansTable tbody');
    tbody.innerHTML = '';

    if (!data?.scans?.length) {
        tbody.innerHTML = emptyRow(6, 'No scans found');
        return;
    }

    data.scans.forEach(s => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><strong>#${s.id}</strong></td>
            <td>${truncate(s.repo_path || '—', 50)}</td>
            <td>${s.total_findings ?? '—'}</td>
            <td>${formatDate(s.started_at)}</td>
            <td>${formatDate(s.finished_at)}</td>
            <td><button class="btn btn-danger btn-sm" onclick="deleteScanHandler(${s.id}, event)">🗑️ Delete</button></td>
        `;
        tbody.appendChild(tr);
    });
}

// ─── Findings Table ───
async function loadFindings() {
    const tbody = $('#findingsTable tbody');
    tbody.innerHTML = '';

    if (!selectedScan) {
        $('#findingsCount').textContent = 0;
        tbody.innerHTML = emptyRow(7, 'No scan selected');
        return;
    }

    const data = await api(`/scans/${selectedScan}/findings`);
    $('#findingsCount').textContent = data?.findings?.length || 0;
    $('#findingsCount').textContent = data?.findings?.length || 0;

    if (!data?.findings?.length) {
        tbody.innerHTML = emptyRow(7, 'No findings for this scan');
        return;
    }

    data.findings.forEach(f => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>#${f.id}</td>
            <td><code>${f.check_id || '—'}</code></td>
            <td>${truncate(f.file_path || '—', 35)}</td>
            <td>${f.start_line || '—'}</td>
            <td>${sevBadge(f.severity)}</td>
            <td title="${escapeHtml(f.message || '')}">${truncate(f.message || '—', 45)}</td>
            <td><button class="btn btn-secondary btn-sm" onclick="showFindingContext(${f.id})">🔍 Context</button></td>
        `;
        tbody.appendChild(tr);
    });
}

// ─── Finding Context Modal ───
async function showFindingContext(findingId) {
    const ctx = await api(`/findings/${findingId}/context`);
    if (!ctx) return;

    const details = $('#contextDetails');
    details.innerHTML = `
        <p><strong>File:</strong> <code>${ctx.file_path}</code> (Line ${ctx.target_line})</p>
        <p><strong>Enclosing Function:</strong> <code>${ctx.enclosing_function || 'None (Module Level)'}</code></p>
    `;

    const viewer = $('#contextCodeViewer');
    viewer.textContent = ctx.function_body || ctx.raw_lines || '(No code snippet available)';
    $('#contextModal').classList.add('open');
}
window.showFindingContext = showFindingContext;

// ─── Analyses Table ───
async function loadAnalyses() {
    if (!selectedScan) return;

    const data = await api(`/scans/${selectedScan}/analyses`);
    const tbody = $('#analysesTable tbody');
    tbody.innerHTML = '';
    $('#analysesCount').textContent = data?.analyses?.length || 0;

    if (!data?.analyses?.length) {
        tbody.innerHTML = emptyRow(8, 'No analyses yet. Click ⚡ Analyze.');
        return;
    }

    data.analyses.forEach(a => {
        const score = (a.plausibility_score || 0);
        const scoreColor = score >= 0.7 ? 'var(--color-error)' : score >= 0.4 ? 'var(--color-warning)' : 'var(--color-success)';
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>#${a.id}</td>
            <td><code>${a.check_id || '—'}</code></td>
            <td>${truncate(a.file_path || '—', 30)}</td>
            <td>${a.start_line || '—'}</td>
            <td>${a.provider || '—'}</td>
            <td>
                <div class="score-bar">
                    <div class="score-fill"><div class="score-fill-inner" style="width:${score*100}%;background:${scoreColor}"></div></div>
                    <span>${score.toFixed(2)}</span>
                </div>
            </td>
            <td>${a.is_true_positive ? '✅ Yes' : '❌ No'}</td>
            <td title="${escapeHtml(a.explanation || '')}">${truncate(a.explanation || '—', 40)}</td>
        `;
        tbody.appendChild(tr);
    });
}

// ─── Verifications Table ───
async function loadVerifications() {
    if (!selectedScan) return;

    const data = await api(`/scans/${selectedScan}/verifications`);
    const tbody = $('#verificationsTable tbody');
    tbody.innerHTML = '';
    $('#verificationsCount').textContent = data?.verifications?.length || 0;

    if (!data?.verifications?.length) {
        tbody.innerHTML = emptyRow(6, 'No verifications yet. Click 🧪 Verify.');
        return;
    }

    data.verifications.forEach(v => {
        const tr = document.createElement('tr');
        tr.classList.add('clickable-row');
        tr.innerHTML = `
            <td>#${v.id}</td>
            <td><code>${v.check_id || '—'}</code></td>
            <td>${truncate(v.file_path || '—', 30)}</td>
            <td>${v.start_line || '—'}</td>
            <td>${statusBadge(v.status)}</td>
            <td>${v.execution_time_ms ? v.execution_time_ms.toFixed(1) + 'ms' : '—'}</td>
        `;
        tr.addEventListener('click', () => showVerifDetail(v));
        tbody.appendChild(tr);
    });
}

function showVerifDetail(v) {
    const modal = $('#verifModal');
    const log = $('#verifLogViewer');
    log.textContent = v.output_log || '(no output captured)';
    modal.classList.add('open');
}

// ─── Fixes Table ───
async function loadFixes() {
    if (!selectedScan) return;

    const data = await api(`/scans/${selectedScan}/fixes`);
    const tbody = $('#fixesTable tbody');
    tbody.innerHTML = '';
    $('#fixesCount').textContent = data?.fixes?.length || 0;

    if (!data?.fixes?.length) {
        tbody.innerHTML = emptyRow(8, 'No fixes yet. Click 🛠️ Fix.');
        return;
    }

    data.fixes.forEach(f => {
        const tr = document.createElement('tr');
        tr.classList.add('clickable-row');
        tr.innerHTML = `
            <td>#${f.id}</td>
            <td><code>${f.check_id || '—'}</code></td>
            <td>${truncate(f.file_path || '—', 30)}</td>
            <td>${f.start_line || '—'}</td>
            <td>${f.provider || '—'}</td>
            <td>${fixStatusBadge(f.status)}</td>
            <td><code>${truncate(f.branch_name || '—', 25)}</code></td>
            <td>${f.pr_url ? `<a href="${f.pr_url}" target="_blank" class="pr-link" onclick="event.stopPropagation()">View PR 🔗</a>` : '—'}</td>
        `;
        tr.addEventListener('click', () => showDiffDetail(f));
        tbody.appendChild(tr);
    });
}

function showDiffDetail(f) {
    const modal = $('#diffModal');
    const viewer = $('#diffViewer');

    const explanation = f.explanation ? `<div style="margin-bottom: 1rem; padding: 0.75rem; background: rgba(255,255,255,0.05); border-left: 3px solid var(--color-accent); border-radius: 4px;"><strong>💡 Explanation:</strong> ${escapeHtml(f.explanation)}</div>` : '';
    const diff = f.unified_diff || '(No code diff generated — patch identical to source)';
    
    viewer.innerHTML = `${explanation}<div style="font-weight:600; margin-bottom: 0.5rem; color: var(--color-muted);">Unified Diff:</div><pre style="margin:0;"><code>${colorDiff(diff)}</code></pre>`;
    modal.classList.add('open');
}

// ─── Modals ───
function setupModals() {
    $('#verifModalClose').addEventListener('click', () => $('#verifModal').classList.remove('open'));
    $('#diffModalClose').addEventListener('click', () => $('#diffModal').classList.remove('open'));
    $('#contextModalClose').addEventListener('click', () => $('#contextModal').classList.remove('open'));

    $$('.modal-overlay').forEach(overlay => {
        overlay.addEventListener('click', (e) => {
            if (e.target === overlay) overlay.classList.remove('open');
        });
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            $$('.modal-overlay').forEach(m => m.classList.remove('open'));
        }
    });
}

// ─── Helpers ───
function truncate(str, len) {
    if (!str) return '—';
    return str.length > len ? str.slice(0, len) + '…' : str;
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function formatDate(iso) {
    if (!iso) return '—';
    try {
        const d = new Date(iso);
        return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + ' ' +
               d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
    } catch {
        return '—';
    }
}

function sevBadge(severity) {
    const s = (severity || 'INFO').toUpperCase();
    const cls = s === 'ERROR' ? 'error' : s === 'WARNING' ? 'warning' : 'info';
    return `<span class="sev-badge ${cls}">${s}</span>`;
}

function statusBadge(status) {
    const s = status || 'UNKNOWN';
    let cls = 'error';
    if (s === 'EXPLOIT_CONFIRMED') cls = 'confirmed';
    else if (s === 'EXPLOIT_FAILED') cls = 'failed';
    else if (s === 'EXECUTION_ERROR') cls = 'error';

    const label = s.replace('EXPLOIT_', '').replace('EXECUTION_', '');
    return `<span class="status-badge ${cls}">${label}</span>`;
}

function fixStatusBadge(status) {
    const s = status || 'UNKNOWN';
    let cls = 'generated';
    if (s === 'FIX_APPLIED') cls = 'applied';
    else if (s === 'FIX_GENERATED') cls = 'generated';
    else if (s.includes('FAILED') || s.includes('ERROR')) cls = 'error';

    const label = s.replace('FIX_', '');
    return `<span class="status-badge ${cls}">${label}</span>`;
}

function colorDiff(diff) {
    return diff.split('\n').map(line => {
        if (line.startsWith('+++') || line.startsWith('---')) return `<span class="diff-hunk">${escapeHtml(line)}</span>`;
        if (line.startsWith('@@'))  return `<span class="diff-hunk">${escapeHtml(line)}</span>`;
        if (line.startsWith('+'))   return `<span class="diff-add">${escapeHtml(line)}</span>`;
        if (line.startsWith('-'))   return `<span class="diff-del">${escapeHtml(line)}</span>`;
        return escapeHtml(line);
    }).join('\n');
}

function emptyRow(cols, message) {
    return `<tr><td colspan="${cols}" class="empty-state"><p>${message}</p></td></tr>`;
}
