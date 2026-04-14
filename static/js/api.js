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
        return this._fetch('/scan/url?' + qs, { method: 'POST' });
    },

    // Batch scan (file upload)
    createBatchScan(formData) {
        return this._fetch('/scan/file', { method: 'POST', body: formData });
    },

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
};
