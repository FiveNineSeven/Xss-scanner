/**
 * Xsscaner Main Application
 */
(function () {
    'use strict';

    // ─── State ─────────────────────────────────────────────
    const S = {
        online: false,
        activeScans: new Map(),   // id → intervalId
        completedScans: new Map(),
        currentResultId: null,
        batchFile: null,
        aiConfig: null,           // loaded from server
    };

    // ─── DOM Refs ──────────────────────────────────────────
    const $ = id => document.getElementById(id);
    const El = {
        tabs:       document.querySelectorAll('.nav-tab'),
        tabContent: document.querySelectorAll('.tab-content'),
        // scan form
        form:         $('scan-form'),
        targetUrl:    $('target_url'),
        scanName:     $('scan_name'),
        outputDir:    $('output_dir'),
        crawlLevel:   $('crawl_level'),
        scanThreads:  $('scan_threads'),
        delay:        $('delay'),
        dalfoxTimeout:$('dalfox_timeout'),
        levelVal:     $('level-val'),
        threadsVal:   $('threads-value'),
        cliCommand:   $('cli-command'),
        crawlOpts:    $('crawl-options'),
        advancedOpts: $('advanced-options'),
        toggleAdv:    $('toggle-advanced'),
        modeRadios:   document.querySelectorAll('input[name="scan_mode"]'),
        startBtn:     $('start-scan-btn'),
        // batch
        dropZone:     $('drop-zone'),
        batchFile:    $('batch-file'),
        batchInfo:    $('batch-file-info'),
        batchName:    $('batch-filename'),
        batchCount:   $('batch-url-count'),
        batchClear:   $('batch-clear'),
        batchStart:   $('batch-start-btn'),
        // presets
        presets:      document.querySelectorAll('.preset-btn'),
        // ai
        toggleAI:     $('toggle-ai'),
        aiOptions:    $('ai-options'),
        aiEnabled:    $('ai_enabled'),
        aiSettings:   $('ai-settings'),
        aiBackend:    document.querySelectorAll('input[name="ai_backend"]'),
        aiModel:      $('ai_model'),
        aiUrl:        $('ai_url'),
        aiUrlLabel:   $('ai-url-label'),
        aiUrlField:   $('ai-url-field'),
        aiKey:        $('ai_key'),
        aiKeyField:   $('ai-key-field'),
        // active
        activeList:   $('active-scans-list'),
        activeEmpty:  $('active-empty'),
        activeBadge:  $('active-badge'),
        // results
        resSelect:    $('results-scan-select'),
        resDownload:  $('download-report-btn'),
        statsRow:     $('stats-row'),
        vulnWrap:     $('vuln-table-wrap'),
        vulnTbody:    $('vuln-tbody'),
        resEmpty:     $('results-empty'),
        resLoading:   $('results-loading'),
        // history
        histBody:     $('history-tbody'),
        histEmpty:    $('history-empty'),
        histRefresh:  $('refresh-history-btn'),
        // api status
        apiStatus:    $('api-status'),
    };

    // ─── Init ──────────────────────────────────────────────
    function init() {
        wireEvents();
        checkHealth();
        updateCLI();
        refreshHistory();
        loadAIConfig();
    }

    // ─── Tab Navigation ────────────────────────────────────
    function switchTab(tab) {
        El.tabs.forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
        El.tabContent.forEach(c => c.classList.toggle('active', c.id === 'tab-' + tab));
        if (tab === 'history') refreshHistory();
        if (tab === 'active') refreshActive();
    }

    // ─── Health ────────────────────────────────────────────
    async function checkHealth() {
        try {
            await API.health();
            S.online = true;
            El.apiStatus.className = 'api-status online';
            El.apiStatus.querySelector('.api-text').textContent = 'Online';
        } catch {
            S.online = false;
            El.apiStatus.className = 'api-status offline';
            El.apiStatus.querySelector('.api-text').textContent = 'Offline';
            toast('API server unreachable — start api_server.py', 'error');
        }
    }

    // ─── CLI Preview ───────────────────────────────────────
    function updateCLI() {
        const url = El.targetUrl.value.trim() || '<target_url>';
        const mode = document.querySelector('input[name="scan_mode"]:checked').value;
        const crawl = mode === 'crawl';
        const level = El.crawlLevel.value;
        const threads = El.scanThreads.value;
        const delay = El.delay.value;
        const timeout = El.dalfoxTimeout.value;
        const name = El.scanName.value.trim();
        const outDir = El.outputDir.value.trim();

        let cmd = `python Xsscaner.py -u ${url}`;
        if (crawl) cmd += ` --crawl --level ${level} --threads ${threads}`;
        if (delay && delay !== '0') cmd += ` --delay ${delay}`;
        if (timeout && timeout !== '30') cmd += ` --dalfox-timeout ${timeout}`;
        if (name) cmd += ` --scan-name ${name}`;
        if (outDir && outDir !== 'scan_results') cmd += ` --output-dir ${outDir}`;

        El.cliCommand.textContent = cmd;
    }

    // ─── Start Single Scan ─────────────────────────────────
    async function startScan(e) {
        e.preventDefault();
        if (!S.online) { toast('API offline', 'error'); return; }

        const url = El.targetUrl.value.trim();
        if (!url) { toast('Enter a target URL', 'error'); return; }
        if (!/^https?:\/\//.test(url)) { toast('URL must start with http:// or https://', 'error'); return; }

        const params = {
            target_url: url,
            crawl: true,  // Always crawl (matching CLI default behavior)
            level: +El.crawlLevel.value || 2,
            threads: +El.scanThreads.value || 5,
            delay: +El.delay.value || 0,
            dalfox_timeout: +El.dalfoxTimeout.value || 30,
            scan_name: El.scanName.value.trim() || undefined,
            output_dir: El.outputDir.value.trim() || 'scan_results',
            // AI params
            ai_enabled: El.aiEnabled && El.aiEnabled.checked || false,
            ai_backend: document.querySelector('input[name="ai_backend"]:checked')?.value || 'ollama',
            ai_model: El.aiModel?.value?.trim() || undefined,
            ai_url: El.aiUrl?.value?.trim() || undefined,
            ai_key: El.aiKey?.value?.trim() || undefined,
        };

        El.startBtn.disabled = true;
        El.startBtn.innerHTML = '<span class="spinner" style="width:16px;height:16px;border-width:2px"></span> Starting...';

        try {
            const res = await API.createScan(params);
            toast(`Scan started: ${res.scan_id}`, 'success');
            watchScan(res.scan_id);
            switchTab('active');
        } catch (err) {
            toast(`Failed: ${err.message}`, 'error');
        } finally {
            El.startBtn.disabled = false;
            El.startBtn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg> Start Scan';
        }
    }

    // ─── Watch Active Scan ─────────────────────────────────
    function watchScan(id) {
        // Add card immediately
        updateActiveCard(id, { scan_id: id, target_url: '...', status: 'started', progress: 0, stage_label: 'Initializing' });

        const iv = setInterval(async () => {
            try {
                const st = await API.getScanStatus(id);
                updateActiveCard(id, st);
                updateActiveBadge();

                if (st.status === 'completed' || st.status === 'failed' || st.status === 'cancelled') {
                    clearInterval(iv);
                    S.activeScans.delete(id);
                    S.completedScans.set(id, st);
                    updateActiveBadge();
                    refreshActive();
                    if (st.status === 'completed') {
                        toast(`Scan completed: ${id}`, 'success');
                        populateResultSelect();
                    } else {
                        toast(`Scan ${st.status}: ${id}`, st.status === 'failed' ? 'error' : 'warning');
                    }
                }
            } catch { /* ignore polling errors */ }
        }, 2500);

        S.activeScans.set(id, iv);
        updateActiveBadge();
    }

    function updateActiveCard(id, data) {
        const existing = El.activeList.querySelector(`[data-sid="${id}"]`);
        const html = renderScanCard(data);
        if (existing) {
            existing.outerHTML = html;
        } else {
            El.activeEmpty.classList.add('hidden');
            El.activeList.insertAdjacentHTML('beforeend', html);
        }
    }

    function updateActiveBadge() {
        const n = S.activeScans.size;
        El.activeBadge.textContent = n;
        El.activeBadge.classList.toggle('hidden', n === 0);
    }

    async function refreshActive() {
        try {
            const scans = await API.listScans();
            const active = scans.filter(s => s.status === 'running' || s.status === 'started');
            if (active.length === 0 && S.activeScans.size === 0) {
                El.activeEmpty.classList.remove('hidden');
            }
        } catch { /* ignore */ }
    }

    // ─── Load Results ──────────────────────────────────────
    async function loadResults(scanId) {
        S.currentResultId = scanId;
        El.resEmpty.classList.add('hidden');
        El.resLoading.classList.remove('hidden');
        El.statsRow.classList.add('hidden');
        El.vulnWrap.classList.add('hidden');
        El.resDownload.disabled = true;

        // Hide AI section
        const aiSection = $('ai-analysis-section');
        if (aiSection) aiSection.classList.add('hidden');

        try {
            const data = await API.getScanResults(scanId);
            let vulns = [];

            const dr = data.detailed_results || {};
            if (dr.final_xss_results) vulns = vulns.concat(dr.final_xss_results);
            if (dr.optimized_xss_results) vulns = vulns.concat(dr.optimized_xss_results);

            El.resLoading.classList.add('hidden');

            if (vulns.length > 0) {
                const st = calcStats(vulns);
                $('stat-high').textContent = st.high;
                $('stat-medium').textContent = st.medium;
                $('stat-low').textContent = st.low;
                $('stat-total').textContent = st.total;
                El.statsRow.classList.remove('hidden');

                El.vulnTbody.innerHTML = vulns.map((v, i) => renderVulnRow(v, i, scanId)).join('');
                El.vulnWrap.classList.remove('hidden');
            } else {
                El.resEmpty.classList.remove('hidden');
            }

            // Show AI analysis results if available
            if (dr.ai_analysis_results) {
                renderAIResults(dr.ai_analysis_results, scanId);
            }

            El.resDownload.disabled = false;
        } catch (err) {
            El.resLoading.classList.add('hidden');
            El.resEmpty.classList.remove('hidden');
            toast(`Load failed: ${err.message}`, 'error');
        }
    }

    // ─── Result Select ─────────────────────────────────────
    async function populateResultSelect() {
        try {
            const scans = await API.listScans('completed');
            El.resSelect.innerHTML = '<option value="">Select a completed scan...</option>';
            scans.forEach(s => {
                const opt = document.createElement('option');
                opt.value = s.scan_id;
                opt.textContent = `${s.scan_name || s.scan_id} — ${s.target_url} (${s.vulnerability_count ?? 0} vulns)`;
                El.resSelect.appendChild(opt);
            });
            if (S.currentResultId) El.resSelect.value = S.currentResultId;
        } catch { /* ignore */ }
    }

    // ─── History ───────────────────────────────────────────
    async function refreshHistory() {
        try {
            const scans = await API.listScans();
            if (scans.length === 0) {
                El.histEmpty.classList.remove('hidden');
                El.histBody.innerHTML = '';
                return;
            }
            El.histEmpty.classList.add('hidden');
            El.histBody.innerHTML = scans.map(s => renderHistoryRow(s)).join('');
        } catch { /* ignore */ }
    }

    // ─── Batch Scan ────────────────────────────────────────
    async function startBatchScan() {
        if (!S.batchFile) { toast('Select a file first', 'error'); return; }
        if (!S.online) { toast('API offline', 'error'); return; }

        const mode = document.querySelector('input[name="scan_mode"]:checked').value;
        const fd = new FormData();
        fd.append('file', S.batchFile);
        // Add query params as form fields won't work — use URL params instead
        const qs = new URLSearchParams({
            crawl: 'true',
            level: El.crawlLevel.value,
            threads: El.scanThreads.value,
            delay: El.delay.value,
            dalfox_timeout: El.dalfoxTimeout.value,
            output_dir: El.outputDir.value || 'scan_results',
        });
        if (El.scanName.value.trim()) qs.set('scan_name', El.scanName.value.trim());

        try {
            const res = await API.createBatchScan(fd);
            toast(`Batch scan started: ${res.total_urls} URLs`, 'success');
            watchScan(res.scan_id);
            switchTab('active');
        } catch (err) {
            toast(`Batch failed: ${err.message}`, 'error');
        }
    }

    // Override API.createBatchScan to pass query params
    API.createBatchScan = async function(formData) {
        const mode = document.querySelector('input[name="scan_mode"]:checked').value;
        const qs = new URLSearchParams({
            crawl: 'true',
            level: El.crawlLevel.value,
            threads: El.scanThreads.value,
            delay: El.delay.value,
            dalfox_timeout: El.dalfoxTimeout.value,
            output_dir: El.outputDir.value || 'scan_results',
        });
        if (El.scanName.value.trim()) qs.set('scan_name', El.scanName.value.trim());
        // AI params
        if (El.aiEnabled && El.aiEnabled.checked) {
            qs.set('ai_enabled', 'true');
            const backend = document.querySelector('input[name="ai_backend"]:checked')?.value || 'ollama';
            qs.set('ai_backend', backend);
            if (El.aiModel?.value?.trim()) qs.set('ai_model', El.aiModel.value.trim());
            if (El.aiUrl?.value?.trim()) qs.set('ai_url', El.aiUrl.value.trim());
            if (backend === 'api' && El.aiKey?.value?.trim()) qs.set('ai_key', El.aiKey.value.trim());
        }
        const res = await fetch(API.base + '/scan/file?' + qs, { method: 'POST', body: formData });
        if (!res.ok) {
            let detail = res.statusText;
            try { const j = await res.json(); detail = j.detail || detail; } catch {}
            throw new Error(detail);
        }
        return res.json();
    };

    // ─── Global Actions (called from rendered HTML) ────────
    window.viewResults = function(id) {
        populateResultSelect().then(() => {
            El.resSelect.value = id;
            switchTab('results');
            loadResults(id);
        });
    };

    window.cancelScan = async function(id) {
        try {
            await API.cancelScan(id);
            toast('Scan cancelled', 'warning');
            if (S.activeScans.has(id)) {
                clearInterval(S.activeScans.get(id));
                S.activeScans.delete(id);
            }
            refreshHistory();
            updateActiveBadge();
        } catch (err) { toast(`Cancel failed: ${err.message}`, 'error'); }
    };

    window.deleteScan = async function(id) {
        if (!confirm('Delete this scan and its results?')) return;
        try {
            await API.deleteScan(id);
            toast('Scan deleted', 'info');
            refreshHistory();
        } catch (err) { toast(`Delete failed: ${err.message}`, 'error'); }
    };

    // ─── AI Config ─────────────────────────────────────────
    async function loadAIConfig() {
        try {
            const res = await API.getAIConfig();
            if (res.available && res.config) {
                S.aiConfig = res.config;
                applyAIConfigToForm(res.config);
            }
        } catch { /* AI config load failed silently */ }
    }

    function applyAIConfigToForm(cfg) {
        if (!El.aiEnabled) return;
        El.aiEnabled.checked = cfg.enabled || false;
        updateAISettingsVisibility();

        const backend = cfg.backend || 'ollama';
        const radio = document.querySelector(`input[name="ai_backend"][value="${backend}"]`);
        if (radio) radio.checked = true;
        updateAIBackendFields(backend);

        if (backend === 'ollama') {
            if (El.aiModel) El.aiModel.value = cfg.ollama?.model || '';
            if (El.aiUrl) El.aiUrl.value = cfg.ollama?.base_url || '';
        } else {
            if (El.aiModel) El.aiModel.value = cfg.api?.model || '';
            if (El.aiUrl) El.aiUrl.value = cfg.api?.base_url || '';
            if (El.aiKey) El.aiKey.value = cfg.api?.api_key || '';
        }
    }

    function updateAISettingsVisibility() {
        if (!El.aiSettings || !El.aiEnabled) return;
        El.aiSettings.classList.toggle('hidden', !El.aiEnabled.checked);
    }

    function updateAIBackendFields(backend) {
        if (!El.aiUrlLabel) return;
        if (backend === 'ollama') {
            El.aiUrlLabel.textContent = 'Ollama URL';
            El.aiUrl.placeholder = 'http://localhost:11434';
            if (El.aiKeyField) El.aiKeyField.classList.add('hidden');
        } else {
            El.aiUrlLabel.textContent = 'API Base URL';
            El.aiUrl.placeholder = 'https://api.openai.com/v1';
            if (El.aiKeyField) El.aiKeyField.classList.remove('hidden');
        }
    }

    function renderAIResults(aiData, scanId) {
        const section = $('ai-analysis-section');
        if (!section) return;

        const meta = $('ai-analysis-meta');
        const cards = $('ai-analysis-cards');

        if (meta) {
            meta.innerHTML = `
                <span class="ai-meta-item">Model: <strong>${aiData.model || 'Unknown'}</strong></span>
                <span class="ai-meta-item">Backend: <strong>${aiData.backend || 'Unknown'}</strong></span>
                <span class="ai-meta-item">Analyzed: <strong>${aiData.total_analyzed || 0}</strong> vulnerabilities</span>
                <span class="ai-meta-item">Time: ${aiData.analyzed_at ? new Date(aiData.analyzed_at).toLocaleString() : 'N/A'}</span>
            `;
        }

        if (cards && aiData.results) {
            cards.innerHTML = aiData.results.map((r, i) => {
                const fpBadge = r.is_false_positive
                    ? '<span class="badge badge-warning">Likely False Positive</span>'
                    : '<span class="badge badge-danger">True Positive</span>';
                const confPct = (r.fp_confidence || 5) * 10;
                return `
                <div class="ai-card">
                    <div class="ai-card-header">
                        <span class="ai-card-index">#${i + 1}</span>
                        <span class="ai-card-severity severity-${(r.severity || 'unknown').toLowerCase()}">${r.severity || 'Unknown'}</span>
                        ${fpBadge}
                        <span class="ai-confidence">Confidence: ${r.fp_confidence || '?'}/10</span>
                    </div>
                    <div class="ai-card-body">
                        <div class="ai-card-url">${r.url || 'N/A'}</div>
                        <div class="ai-card-param">Parameter: ${r.parameter || 'N/A'} | Payload: <code>${escapeHtml(r.payload || 'N/A')}</code></div>
                    </div>
                    <div class="ai-card-sections">
                        <div class="ai-section">
                            <div class="ai-section-title">Explanation</div>
                            <div class="ai-section-text">${escapeHtml(r.explanation || 'N/A')}</div>
                        </div>
                        <div class="ai-section">
                            <div class="ai-section-title">Assessment</div>
                            <div class="ai-section-text">${escapeHtml(r.false_positive_reason || 'N/A')}</div>
                        </div>
                        <div class="ai-section">
                            <div class="ai-section-title">Impact</div>
                            <div class="ai-section-text">${escapeHtml(r.impact || 'N/A')}</div>
                        </div>
                        <div class="ai-section">
                            <div class="ai-section-title">Fix Suggestion</div>
                            <div class="ai-section-text">${escapeHtml(r.fix || 'N/A')}</div>
                        </div>
                    </div>
                </div>`;
            }).join('');
        }

        section.classList.remove('hidden');
    }

    function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    // ─── Wire Events ───────────────────────────────────────
    function wireEvents() {
        // Tabs
        El.tabs.forEach(t => t.addEventListener('click', () => switchTab(t.dataset.tab)));

        // Form
        El.form.addEventListener('submit', startScan);

        // Mode
        El.modeRadios.forEach(r => r.addEventListener('change', () => {
            const crawl = document.querySelector('input[name="scan_mode"]:checked').value === 'crawl';
            El.crawlOpts.classList.toggle('hidden', !crawl);
            updateCLI();
        }));

        // Ranges
        El.crawlLevel.addEventListener('input', e => { El.levelVal.textContent = e.target.value; updateCLI(); });
        El.scanThreads.addEventListener('input', e => {
            // find threads-val — might not exist with new id
            const tv = document.getElementById('threads-val');
            if (tv) tv.textContent = e.target.value;
            updateCLI();
        });

        // All inputs → update CLI
        [El.targetUrl, El.scanName, El.outputDir, El.delay, El.dalfoxTimeout].forEach(el => {
            if (el) el.addEventListener('input', updateCLI);
        });

        // Advanced toggle
        El.toggleAdv.addEventListener('click', () => {
            El.advancedOpts.classList.toggle('hidden');
            El.toggleAdv.classList.toggle('active');
        });

        // AI toggle
        if (El.toggleAI) {
            El.toggleAI.addEventListener('click', () => {
                El.aiOptions.classList.toggle('hidden');
                El.toggleAI.classList.toggle('active');
            });
        }
        if (El.aiEnabled) {
            El.aiEnabled.addEventListener('change', updateAISettingsVisibility);
        }
        if (El.aiBackend) {
            El.aiBackend.forEach(r => r.addEventListener('change', () => {
                updateAIBackendFields(r.value);
            }));
        }

        // Presets
        El.presets.forEach(btn => btn.addEventListener('click', () => {
            const p = btn.dataset.preset;
            if (p === 'basic') {
                document.querySelector('input[value="basic"]').checked = true;
                El.crawlOpts.classList.add('hidden');
                El.targetUrl.value = 'http://testphp.vulnweb.com/listproducts.php?cat=1';
                El.scanName.value = '';
            } else {
                document.querySelector('input[value="crawl"]').checked = true;
                El.crawlOpts.classList.remove('hidden');
                El.targetUrl.value = 'http://testphp.vulnweb.com';
                El.scanName.value = 'deep_crawl';
                El.crawlLevel.value = 3;
                El.scanThreads.value = 10;
                El.levelVal.textContent = '3';
                const tv = document.getElementById('threads-val');
                if (tv) tv.textContent = '10';
            }
            updateCLI();
            toast(`Loaded ${p} preset`, 'info');
        }));

        // Batch — file drop zone
        El.dropZone.addEventListener('click', () => El.batchFile.click());
        El.dropZone.addEventListener('dragover', e => { e.preventDefault(); El.dropZone.classList.add('dragover'); });
        El.dropZone.addEventListener('dragleave', () => El.dropZone.classList.remove('dragover'));
        El.dropZone.addEventListener('drop', e => {
            e.preventDefault();
            El.dropZone.classList.remove('dragover');
            if (e.dataTransfer.files.length) handleBatchFile(e.dataTransfer.files[0]);
        });
        El.batchFile.addEventListener('change', e => { if (e.target.files.length) handleBatchFile(e.target.files[0]); });
        El.batchClear.addEventListener('click', clearBatch);
        El.batchStart.addEventListener('click', startBatchScan);

        // Results scan selector
        El.resSelect.addEventListener('change', e => { if (e.target.value) loadResults(e.target.value); });
        El.resDownload.addEventListener('click', async () => {
            if (!S.currentResultId) { toast('Select a scan first', 'warning'); return; }
            try {
                await API.downloadZip(S.currentResultId);
                toast('Download started', 'success');
            } catch (err) { toast(`Download failed: ${err.message}`, 'error'); }
        });

        // History refresh
        El.histRefresh.addEventListener('click', () => { refreshHistory(); toast('Refreshed', 'info'); });

        // AI Re-analyze button
        const reanalyzeBtn = $('ai-reanalyze-btn');
        if (reanalyzeBtn) {
            reanalyzeBtn.addEventListener('click', async () => {
                if (!S.currentResultId) { toast('Select a scan first', 'warning'); return; }
                reanalyzeBtn.disabled = true;
                reanalyzeBtn.innerHTML = '<span class="spinner" style="width:14px;height:14px;border-width:2px"></span> Analyzing...';
                try {
                    const res = await API.triggerAIAnalysis(S.currentResultId);
                    toast(`AI analysis complete: ${res.total_analyzed} vulnerabilities`, 'success');
                    loadResults(S.currentResultId);
                } catch (err) {
                    toast(`AI analysis failed: ${err.message}`, 'error');
                } finally {
                    reanalyzeBtn.disabled = false;
                    reanalyzeBtn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 11-2.12-9.36L23 10"/></svg> Re-analyze';
                }
            });
        }
    }

    // ─── Batch Helpers ─────────────────────────────────────
    function handleBatchFile(file) {
        if (!file.name.endsWith('.txt') && !file.name.endsWith('.csv')) {
            toast('Only .txt and .csv files supported', 'error'); return;
        }
        const reader = new FileReader();
        reader.onload = e => {
            const urls = e.target.result.split('\n').map(l => l.trim()).filter(l => /^https?:\/\//.test(l));
            if (urls.length === 0) { toast('No valid URLs in file', 'error'); return; }
            S.batchFile = file;
            El.batchName.textContent = file.name;
            El.batchCount.textContent = `${urls.length} URLs`;
            El.batchInfo.classList.remove('hidden');
            El.dropZone.classList.add('hidden');
        };
        reader.readAsText(file);
    }

    function clearBatch() {
        S.batchFile = null;
        El.batchFile.value = '';
        El.batchInfo.classList.add('hidden');
        El.dropZone.classList.remove('hidden');
    }

    // ─── Boot ──────────────────────────────────────────────
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();

// ================================================================
// AI 修复弹窗逻辑（全局，供 components.js 中的按钮 onclick 调用）
// ================================================================
(function () {
    'use strict';

    // 当前修复状态
    let _currentFixId   = null;
    let _currentScanId  = null;
    let _currentVulnIdx = null;

    const modal    = () => document.getElementById('fix-modal');
    const loading  = () => document.getElementById('fix-loading');
    const result   = () => document.getElementById('fix-result');
    const errBox   = () => document.getElementById('fix-error');
    const errMsg   = () => document.getElementById('fix-error-msg');

    function _showState(state) {
        ['fix-loading','fix-result','fix-error'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.classList.toggle('hidden', id !== state);
        });
    }

    function _closeModal() {
        const m = modal();
        if (m) m.classList.add('hidden');
        _currentFixId = null;
    }

    function _renderFixResult(data) {
        _currentFixId = data.fix_id;

        // Meta bar
        document.getElementById('fix-meta-url').textContent = data.vuln_url || '';
        const badge = document.getElementById('fix-mode-badge');
        if (data.mode === 'whitebox') {
            badge.textContent = '白盒修复'; badge.className = 'fix-mode-badge whitebox';
        } else {
            badge.textContent = '黑盒建议'; badge.className = 'fix-mode-badge blackbox';
        }

        // Principle
        document.getElementById('fix-principle-box').textContent = data.fix_principle || '';

        // Diff
        document.getElementById('fix-original-code').textContent = data.original_code || '';
        document.getElementById('fix-fixed-code').textContent    = data.fixed_code    || '';

        // Explanation
        document.getElementById('fix-explanation').textContent = data.explanation || '';

        // Buttons
        const applyBtn  = document.getElementById('fix-apply-btn');
        const verifyBtn = document.getElementById('fix-verify-btn');
        const verifyRes = document.getElementById('fix-verify-result');

        if (data.mode === 'whitebox') {
            applyBtn.classList.remove('hidden');
            if (data.status === 'applied' || data.status === 'verified') {
                applyBtn.disabled = true;
                applyBtn.textContent = '✓ 已应用';
                verifyBtn.classList.remove('hidden');
                verifyBtn.disabled = false;
            } else {
                applyBtn.disabled = false;
                applyBtn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg> 应用修复';
                verifyBtn.classList.add('hidden');
            }
        } else {
            applyBtn.classList.add('hidden');
            verifyBtn.classList.add('hidden');
        }

        verifyRes.classList.add('hidden');

        // Show verified result if already done
        if (data.still_vulnerable === false) {
            verifyRes.className = 'fix-verify-result fix-verify-success';
            verifyRes.innerHTML = '✅ 修复验证成功 — 漏洞已消除';
            verifyRes.classList.remove('hidden');
        } else if (data.still_vulnerable === true) {
            verifyRes.className = 'fix-verify-result fix-verify-fail';
            verifyRes.innerHTML = '❌ 修复验证失败 — 漏洞仍然存在';
            verifyRes.classList.remove('hidden');
        }

        _showState('fix-result');
    }

    async function _doAnalyze() {
        _showState('fix-loading');
        try {
            const data = await API.fixAnalyze(_currentScanId, _currentVulnIdx);
            _renderFixResult(data);
        } catch (err) {
            errMsg().textContent = err.message || '分析失败，请检查 AI 配置是否正确';
            _showState('fix-error');
        }
    }

    // ── 全局入口（供 components.js 的 onclick 调用） ──────────
    window.openFixModal = async function (scanId, vulnIndex) {
        _currentScanId  = scanId;
        _currentVulnIdx = vulnIndex;
        _currentFixId   = null;

        const m = modal();
        if (!m) return;
        m.classList.remove('hidden');
        await _doAnalyze();
    };

    // ── 绑定弹窗内部按钮 ──────────────────────────────────────
    document.addEventListener('DOMContentLoaded', () => {
        // 关闭按钮
        document.getElementById('fix-modal-close')?.addEventListener('click', _closeModal);
        document.getElementById('fix-modal-backdrop')?.addEventListener('click', _closeModal);

        // 应用修复
        document.getElementById('fix-apply-btn')?.addEventListener('click', async () => {
            if (!_currentFixId) return;
            const btn = document.getElementById('fix-apply-btn');
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner" style="width:12px;height:12px;border-width:2px"></span> 应用中...';
            try {
                await API.fixApply(_currentFixId);
                toast('修复已应用，靶场正在重启...', 'success');
                btn.textContent = '✓ 已应用';
                const verifyBtn = document.getElementById('fix-verify-btn');
                verifyBtn.classList.remove('hidden');
                verifyBtn.disabled = false;
            } catch (err) {
                toast(`应用失败: ${err.message}`, 'error');
                btn.disabled = false;
                btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg> 应用修复';
            }
        });

        // 验证修复
        document.getElementById('fix-verify-btn')?.addEventListener('click', async () => {
            if (!_currentFixId) return;
            const btn = document.getElementById('fix-verify-btn');
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner" style="width:12px;height:12px;border-width:2px"></span> 验证中...';
            try {
                const res = await API.fixVerify(_currentFixId);
                const box = document.getElementById('fix-verify-result');
                box.classList.remove('hidden');
                if (res.still_vulnerable === false) {
                    box.className = 'fix-verify-result fix-verify-success';
                    box.innerHTML = `✅ 修复验证成功 — ${res.detail || '漏洞已消除'}`;
                    toast('修复验证成功！漏洞已消除', 'success');
                } else {
                    box.className = 'fix-verify-result fix-verify-fail';
                    box.innerHTML = `❌ 修复验证失败 — ${res.detail || '漏洞仍然存在'}`;
                    toast('修复验证失败，漏洞仍存在', 'error');
                }
            } catch (err) {
                toast(`验证失败: ${err.message}`, 'error');
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M8 12l2 2 4-4"/></svg> 验证修复';
            }
        });

        // 复制修复代码
        document.getElementById('fix-copy-btn')?.addEventListener('click', () => {
            const code = document.getElementById('fix-fixed-code')?.textContent || '';
            navigator.clipboard.writeText(code).then(() => toast('修复代码已复制', 'success'));
        });

        // 重新生成
        document.getElementById('fix-regen-btn')?.addEventListener('click', () => {
            _currentFixId = null;
            _doAnalyze();
        });

        // 错误重试
        document.getElementById('fix-retry-btn')?.addEventListener('click', _doAnalyze);
    });
})();

// ================================================================
// 靶场管理面板逻辑
// ================================================================
(function () {
    'use strict';

    let _panelVisible = false;

    function _setPanelVisible(v) {
        _panelVisible = v;
        const panel = document.getElementById('target-panel');
        if (panel) panel.classList.toggle('hidden', !v);
    }

    async function _refreshTargetInfo() {
        try {
            const info = await API.targetInfo();
            const dot      = document.getElementById('target-dot');
            const txt      = document.getElementById('target-status-text');
            const link     = document.getElementById('target-url-link');
            const startBtn = document.getElementById('target-start-btn');
            const stopBtn  = document.getElementById('target-stop-btn');
            const vulnList = document.getElementById('target-vuln-list');

            if (dot) dot.className = 'target-dot' + (info.running ? ' running' : '');
            if (txt) txt.textContent = info.running ? `运行中 :${info.target_port}` : '未运行';
            if (link) {
                link.classList.toggle('hidden', !info.running);
                if (info.running && info.url) link.href = info.url;
            }
            if (startBtn) startBtn.classList.toggle('hidden', info.running);
            if (stopBtn)  stopBtn.classList.toggle('hidden', !info.running);

            // Render vuln list
            if (vulnList && info.vulnerabilities) {
                vulnList.innerHTML = info.vulnerabilities.map(v => `
                    <div class="target-vuln-item" onclick="useTargetUrl('${encodeURIComponent(info.url || '')}','${encodeURIComponent(v.path)}','${encodeURIComponent(v.param)}')">
                        <span class="vuln-path">${v.path}?${v.param}=</span>
                        <span class="vuln-type-badge">${v.type}</span>
                    </div>`).join('');
            }
        } catch { /* ignore when API is offline */ }
    }

    window.useTargetUrl = function (baseUrl, path, param) {
        const url = decodeURIComponent(baseUrl) + decodeURIComponent(path) + '?' + decodeURIComponent(param) + '=test';
        const targetInput = document.getElementById('target_url');
        if (targetInput) {
            targetInput.value = url;
            // Trigger CLI update
            targetInput.dispatchEvent(new Event('input'));
        }
        // Switch to scan tab
        document.querySelector('.nav-tab[data-tab="scan"]')?.click();
        _setPanelVisible(false);
        toast('扫描目标已填入，可直接点击 Start Scan', 'info');
    };

    document.addEventListener('DOMContentLoaded', () => {
        document.getElementById('target-fab-btn')?.addEventListener('click', () => {
            _setPanelVisible(!_panelVisible);
            if (_panelVisible) _refreshTargetInfo();
        });
        document.getElementById('target-panel-close')?.addEventListener('click', () => _setPanelVisible(false));

        document.getElementById('target-start-btn')?.addEventListener('click', async () => {
            const btn = document.getElementById('target-start-btn');
            if (btn) { btn.disabled = true; btn.textContent = '启动中...'; }
            try {
                await API.targetStart();
                toast('靶场已启动 http://localhost:8888', 'success');
                await _refreshTargetInfo();
            } catch (err) {
                toast(`启动失败: ${err.message}`, 'error');
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = '启动靶场'; }
            }
        });

        document.getElementById('target-stop-btn')?.addEventListener('click', async () => {
            try {
                await API.targetStop();
                toast('靶场已停止', 'info');
                await _refreshTargetInfo();
            } catch (err) {
                toast(`停止失败: ${err.message}`, 'error');
            }
        });

        document.getElementById('target-reset-btn')?.addEventListener('click', async () => {
            try {
                const res = await API.targetReset();
                toast(res.message || '重置成功', 'success');
                await _refreshTargetInfo();
            } catch (err) {
                toast(`重置失败: ${err.message}`, 'error');
            }
        });
    });
})();
