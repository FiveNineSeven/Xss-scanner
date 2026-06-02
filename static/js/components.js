/**
 * Xsscaner UI Components
 */

/* ---------- helpers ---------- */
function esc(t) { const d = document.createElement('div'); d.textContent = t ?? ''; return d.innerHTML; }

function sevClass(s) {
    const u = (s || '').toUpperCase();
    if (u === 'HIGH' || u === 'CRITICAL') return 'sev-high';
    if (u === 'MEDIUM') return 'sev-medium';
    if (u === 'LOW')    return 'sev-low';
    return 'sev-unknown';
}
function srcClass(s) { return (s || '').toLowerCase() === 'dalfox' ? 'src-dalfox' : 'src-xsstrike'; }
function statusClass(s) {
    return { started:'status-running', running:'status-running', completed:'status-completed',
             failed:'status-failed', cancelled:'status-cancelled' }[s] || 'status-running';
}
function statusLabel(s) {
    return { started:'Started', running:'Running', completed:'Completed',
             failed:'Failed', cancelled:'Cancelled' }[s] || s;
}
function fmtDuration(d) {
    if (!d) return '-';
    if (d < 60) return `${Math.round(d)}s`;
    const m = Math.floor(d/60), s = Math.round(d%60);
    return `${m}m ${s}s`;
}

/* ---------- toast ---------- */
function toast(msg, type='info') {
    document.querySelectorAll('.toast').forEach(t => t.remove());
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = msg;
    document.body.appendChild(el);
    setTimeout(() => {
        el.style.animation = 'slideOut .25s ease forwards';
        setTimeout(() => el.remove(), 250);
    }, 4000);
}

/* ---------- scan card (active) ---------- */
function renderScanCard(scan) {
    const pct = scan.progress || 0;
    const animated = scan.status === 'running' || scan.status === 'started' ? 'animated' : '';
    return `
    <div class="scan-card" data-sid="${esc(scan.scan_id)}">
        <div class="scan-card-top">
            <span class="scan-card-url" title="${esc(scan.target_url)}">${esc(scan.target_url)}</span>
            <span class="status-badge ${statusClass(scan.status)}">${statusLabel(scan.status)}</span>
        </div>
        <div class="progress-bar">
            <div class="progress-fill ${animated}" style="width:${pct}%"></div>
        </div>
        <div class="scan-card-meta">
            <span>${esc(scan.stage_label || scan.message || '')}</span>
            <span>${pct}%</span>
        </div>
    </div>`;
}

/* ---------- vuln table row ---------- */
function renderVulnRow(v, i, scanId) {
    const url = v.url || v.data || v.injection_point || '-';
    const param = v.parameter || v.param || '-';
    const payload = v.payload || v.best_payload || '-';
    const sev = (v.severity || 'Unknown').toUpperCase();
    const src = v.source || 'Unknown';
    const sid = scanId ? `data-scan-id="${esc(scanId)}"` : '';
    return `<tr>
        <td>${i+1}</td>
        <td class="cell-url" title="${esc(url)}">${esc(url)}</td>
        <td>${esc(param)}</td>
        <td><span class="sev ${sevClass(sev)}">${esc(sev)}</span></td>
        <td class="cell-payload" title="${esc(payload)}">${esc(payload)}</td>
        <td><span class="src ${srcClass(src)}">${esc(src)}</span></td>
        <td>
            <button class="btn-fix-trigger" onclick="openFixModal('${esc(scanId||'')}', ${i})" title="AI 自动修复">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
                AI 修复
            </button>
        </td>
    </tr>`;
}

/* ---------- history row ---------- */
function renderHistoryRow(s) {
    const pct = s.progress || 0;
    let actions = '';
    if (s.status === 'completed') {
        actions = `<button class="btn-ghost" onclick="viewResults('${esc(s.scan_id)}')">View</button>`;
    }
    if (s.status === 'running' || s.status === 'started') {
        actions = `<button class="btn-ghost" onclick="cancelScan('${esc(s.scan_id)}')">Cancel</button>`;
    }
    if (s.status === 'completed' || s.status === 'failed' || s.status === 'cancelled') {
        actions += ` <button class="btn-ghost" onclick="deleteScan('${esc(s.scan_id)}')" style="color:var(--red)">Delete</button>`;
    }
    return `<tr>
        <td class="cell-url" title="${esc(s.scan_id)}">${esc(s.scan_name || s.scan_id)}</td>
        <td class="cell-url" title="${esc(s.target_url)}">${esc(s.target_url)}</td>
        <td><span class="status-badge ${statusClass(s.status)}">${statusLabel(s.status)}</span></td>
        <td>
            <div class="progress-bar" style="width:80px;display:inline-block;vertical-align:middle">
                <div class="progress-fill" style="width:${pct}%"></div>
            </div>
            <span style="font-size:.75rem;color:var(--text-4);margin-left:.35rem">${pct}%</span>
        </td>
        <td style="font-weight:600;color:var(--accent-light)">${s.vulnerability_count ?? 0}</td>
        <td>${fmtDuration(s.duration)}</td>
        <td style="font-size:.75rem;color:var(--text-4)">${(s.created_at||'').replace('T',' ').slice(0,19)}</td>
        <td style="white-space:nowrap">${actions}</td>
    </tr>`;
}

/* ---------- stats ---------- */
function calcStats(vulns) {
    const st = { high:0, medium:0, low:0, total:0 };
    if (!Array.isArray(vulns)) return st;
    vulns.forEach(v => {
        const s = (v.severity || '').toUpperCase();
        if (s === 'HIGH' || s === 'CRITICAL') st.high++;
        else if (s === 'MEDIUM') st.medium++;
        else st.low++;
        st.total++;
    });
    return st;
}
