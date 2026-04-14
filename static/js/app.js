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

                El.vulnTbody.innerHTML = vulns.map((v, i) => renderVulnRow(v, i)).join('');
                El.vulnWrap.classList.remove('hidden');
            } else {
                El.resEmpty.classList.remove('hidden');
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
