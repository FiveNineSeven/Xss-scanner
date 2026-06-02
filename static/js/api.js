/**
 * Xsscaner API Client
 */
const API = {
    base: '',

    async _fetch(path, opts = {}) {
        const res = await fetch(this.base + path, opts);
        if (!res.ok) {
            let detail = res.statusText;
            try { const j = await res.json(); detail = j.detail || detail; } catch {}
            const err = new Error(detail);
            err.status = res.status;
            throw err;
        }
        if (res.headers.get('content-type')?.includes('application/json')) {
            return res.json();
        }
        return res;
    },

    // Health
    health()          { return this._fetch('/health'); },

    // Create single-URL scan  (all CLI params)
    createScan(p) {
        const qs = new URLSearchParams({
            target_url:     p.target_url,
            crawl:          String(p.crawl ?? true),
            level:          String(p.level ?? 2),
            threads:        String(p.threads ?? 5),
            delay:          String(p.delay ?? 0),
            dalfox_timeout: String(p.dalfox_timeout ?? 30),
            output_dir:     p.output_dir || 'scan_results',
        });
        if (p.scan_name) qs.set('scan_name', p.scan_name);
        // AI params
        if (p.ai_enabled) {
            qs.set('ai_enabled', 'true');
            if (p.ai_backend) qs.set('ai_backend', p.ai_backend);
            if (p.ai_model) qs.set('ai_model', p.ai_model);
            if (p.ai_url) qs.set('ai_url', p.ai_url);
            if (p.ai_key) qs.set('ai_key', p.ai_key);
        }
        return this._fetch('/scan/url?' + qs, { method: 'POST' });
    },

    // Batch scan (file upload)
    createBatchScan(formData) {
        return this._fetch('/scan/file', { method: 'POST', body: formData });
    },

    // AI config
    getAIConfig()           { return this._fetch('/ai/config'); },
    updateAIConfig(config)  { return this._fetch('/ai/config', { method: 'POST', body: JSON.stringify(config), headers: { 'Content-Type': 'application/json' } }); },
    triggerAIAnalysis(id)   { return this._fetch(`/ai/analyze/${id}`, { method: 'POST' }); },

    // Scan status / list / results / logs / download
    getScanStatus(id)   { return this._fetch(`/scan/status/${id}`); },
    getScanResults(id)  { return this._fetch(`/scan/results/${id}`); },
    getScanLogs(id)     { return this._fetch(`/scan/logs/${id}?tail=200`); },
    listScans(status)   { return this._fetch('/scans' + (status ? `?status=${status}` : '')); },

    async downloadZip(id) {
        const res = await fetch(this.base + `/scan/download/${id}`);
        if (!res.ok) throw new Error('Download failed');
        const blob = await res.blob();
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `${id}_results.zip`;
        a.click();
        URL.revokeObjectURL(a.href);
    },

    cancelScan(id)  { return this._fetch(`/scan/cancel/${id}`,  { method: 'POST' }); },
    deleteScan(id)  { return this._fetch(`/scan/${id}`,         { method: 'DELETE' }); },

    // Fix proposals
    fixAnalyze(scanId, vulnIndex) {
        return this._fetch(`/fix/analyze?scan_id=${encodeURIComponent(scanId)}&vuln_index=${vulnIndex}`, { method: 'POST' });
    },
    fixApply(fixId)  { return this._fetch(`/fix/apply/${fixId}`,  { method: 'POST' }); },
    fixVerify(fixId) { return this._fetch(`/fix/verify/${fixId}`, { method: 'POST' }); },
    fixGet(fixId)    { return this._fetch(`/fix/${fixId}`); },
    fixList(scanId)  { return this._fetch(`/fix/list` + (scanId ? `?scan_id=${encodeURIComponent(scanId)}` : '')); },

    // Test target management
    targetInfo()  { return this._fetch('/target/info'); },
    targetStart() { return this._fetch('/target/start', { method: 'POST' }); },
    targetStop()  { return this._fetch('/target/stop',  { method: 'POST' }); },
    targetReset() { return this._fetch('/target/reset', { method: 'POST' }); },
};
