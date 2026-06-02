"""
Xsscaner HTTP API Server
Provides RESTful API interface for XSS vulnerability scanning
Supports all CLI parameters from Xsscaner.py

Usage:
    python api_server.py

Endpoints:
    GET  /              - Web UI
    GET  /health        - Health check
    POST /scan/url      - Start URL scan (all CLI params)
    POST /scan/file     - Batch scan from URL file
    GET  /scans         - List all scans
    GET  /scan/status/{scan_id}   - Scan status & progress
    GET  /scan/results/{scan_id}  - Detailed results
    GET  /scan/logs/{scan_id}     - Scan logs
    GET  /scan/download/{scan_id} - Download results ZIP
    POST /scan/cancel/{scan_id}   - Cancel running scan
    DELETE /scan/{scan_id}        - Delete scan & results
"""

import os
import sys
import json
import time
import shutil
import asyncio
import logging
import tempfile
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from collections import deque

try:
    from fastapi import FastAPI, File, UploadFile, HTTPException, BackgroundTasks
    from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.staticfiles import StaticFiles
    import uvicorn
except ImportError as e:
    print(f"Missing FastAPI dependencies: {e}")
    print("Run: pip install fastapi uvicorn python-multipart")
    sys.exit(1)

from Xsscaner import XSSAutomationTool

# AI analyzer (optional)
try:
    from ai_analyzer import (
        AIAnalyzer, AIAnalyzerConfig, load_ai_config, save_ai_config, generate_ai_report
    )
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False

# Vulnerability fixer (optional)
try:
    from vulnerability_fixer import VulnerabilityFixer, FixProposal
    FIXER_AVAILABLE = True
except ImportError:
    FIXER_AVAILABLE = False

logger = logging.getLogger(__name__)

# ============================================================================
# FastAPI App
# ============================================================================
app = FastAPI(
    title="Xsscaner API",
    description="XSS Vulnerability Scanner - XSStrike + Dalfox",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================================
# Storage
# ============================================================================
scan_store: Dict[str, Dict[str, Any]] = {}
scan_logs: Dict[str, deque] = {}
MAX_LOG_ENTRIES = 500

# Thread pool (ThreadPoolExecutor so scanner objects stay in-process for log capture)
thread_pool = ThreadPoolExecutor(max_workers=3)


# ============================================================================
# Log Capture
# ============================================================================
class ScanLogCapture(logging.Handler):
    """Captures log messages into per-scan deque for API access."""
    def __init__(self, scan_id: str):
        super().__init__()
        self.scan_id = scan_id

    def emit(self, record: logging.LogRecord):
        if self.scan_id in scan_logs:
            scan_logs[self.scan_id].append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "level": record.levelname,
                "message": record.getMessage(),
            })
            if len(scan_logs[self.scan_id]) > MAX_LOG_ENTRIES:
                scan_logs[self.scan_id].popleft()


# ============================================================================
# Scan Stages
# ============================================================================
SCAN_STAGES = [
    {"key": "initializing",     "progress": 5,  "label": "初始化扫描器"},
    {"key": "xsstrike_scan",    "progress": 20, "label": "XSStrike URL 扫描"},
    {"key": "dalfox_url_scan",  "progress": 45, "label": "Dalfox URL 扫描"},
    {"key": "dalfox_file_scan", "progress": 70, "label": "Dalfox 文件扫描"},
    {"key": "merging",          "progress": 90, "label": "合并去重结果"},
    {"key": "ai_analysis",      "progress": 95, "label": "AI 智能分析"},
]


def _create_scan_entry(scan_id: str, target_url: str, scan_name: Optional[str], options: dict):
    scan_store[scan_id] = {
        "scan_id": scan_id,
        "target_url": target_url,
        "scan_name": scan_name or scan_id,
        "status": "started",
        "stage": "initializing",
        "stage_label": "初始化",
        "progress": 0,
        "message": "扫描已启动",
        "options": options,
        "created_at": datetime.now().isoformat(),
        "started_at": time.time(),
        "duration": None,
        "results": None,
        "error": None,
    }
    scan_logs[scan_id] = deque(maxlen=MAX_LOG_ENTRIES)


def _update_stage(scan_id: str, stage_key: str, progress: Optional[int] = None, message: Optional[str] = None):
    if scan_id not in scan_store:
        return
    scan = scan_store[scan_id]
    scan["stage"] = stage_key
    for stage in SCAN_STAGES:
        if stage["key"] == stage_key:
            scan["progress"] = progress if progress is not None else stage["progress"]
            scan["message"] = message or stage["label"]
            scan["stage_label"] = stage["label"]
            return
    # custom progress update
    if progress is not None:
        scan["progress"] = progress
    if message:
        scan["message"] = message


def _finish_scan(scan_id: str, success: bool, error: Optional[str] = None):
    if scan_id not in scan_store:
        return
    scan = scan_store[scan_id]
    scan["status"] = "completed" if success else "failed"
    scan["progress"] = 100 if success else scan["progress"]
    scan["message"] = "扫描完成" if success else f"扫描失败: {error}"
    scan["completed_at"] = datetime.now().isoformat()
    scan["duration"] = round(time.time() - scan["started_at"], 2)
    if error:
        scan["error"] = error


def _count_vulns(scan_id: str) -> int:
    scan = scan_store.get(scan_id)
    if not scan:
        return 0
    results_dir = Path(scan.get("options", {}).get("output_dir", "scan_results")) / scan_id
    final_file = results_dir / "final_xss_results.json"
    if final_file.exists():
        try:
            with open(final_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return len(data) if isinstance(data, list) else 0
        except Exception:
            pass
    return 0


def _build_ai_config(options: dict) -> Optional["AIAnalyzerConfig"]:
    """Build AIAnalyzerConfig from scan options, falling back to config file."""
    if not AI_AVAILABLE:
        return None
    config = load_ai_config()
    # Override with scan-specific options
    if options.get("ai_enabled"):
        config.enabled = True
    if options.get("ai_backend"):
        config.backend = options["ai_backend"]
    if options.get("ai_model"):
        if config.backend == "ollama":
            config.ollama_model = options["ai_model"]
        else:
            config.api_model = options["ai_model"]
    if options.get("ai_url"):
        if config.backend == "ollama":
            config.ollama_base_url = options["ai_url"]
        else:
            config.api_base_url = options["ai_url"]
    if options.get("ai_key"):
        config.api_key = options["ai_key"]
    return config


# ============================================================================
# Static Files & Templates
# ============================================================================
static_dir = Path("static")
templates_dir = Path("templates")
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


# ============================================================================
# Endpoints
# ============================================================================

@app.get("/health")
async def health_check():
    active = len([s for s in scan_store.values() if s["status"] in ("started", "running")])
    return {
        "status": "healthy",
        "service": "Xsscaner API",
        "version": "1.0.0",
        "active_scans": active,
        "total_scans": len(scan_store),
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/", response_class=HTMLResponse)
async def root():
    index_file = templates_dir / "index.html"
    if index_file.exists():
        return HTMLResponse(content=index_file.read_text(encoding="utf-8"))
    return JSONResponse({"message": "Xsscaner API", "version": "1.0.0", "ui": "index.html not found"})


@app.get("/ui", response_class=HTMLResponse)
async def ui():
    return await root()


# ---------- Scan URL ----------

@app.post("/scan/url")
async def scan_url(
    background_tasks: BackgroundTasks,
    target_url: str,
    crawl: bool = True,
    level: int = 2,
    threads: int = 5,
    delay: int = 0,
    dalfox_timeout: int = 30,
    scan_name: Optional[str] = None,
    output_dir: str = "scan_results",
    ai_enabled: bool = False,
    ai_backend: Optional[str] = None,
    ai_model: Optional[str] = None,
    ai_url: Optional[str] = None,
    ai_key: Optional[str] = None,
):
    """Start XSS scan — mirrors all CLI parameters."""
    if not target_url.startswith(("http://", "https://")):
        raise HTTPException(400, "URL 必须以 http:// 或 https:// 开头")
    if not 1 <= level <= 5:
        raise HTTPException(400, "爬虫深度必须在 1-5 之间")
    if not 1 <= threads <= 20:
        raise HTTPException(400, "线程数必须在 1-20 之间")
    if not 0 <= delay <= 60:
        raise HTTPException(400, "延迟必须在 0-60 秒之间")
    if not 10 <= dalfox_timeout <= 300:
        raise HTTPException(400, "Dalfox 超时必须在 10-300 秒之间")

    sid = scan_name or f"scan_{int(time.time())}_{os.getpid()}"
    options = {
        "crawl": crawl, "level": level, "threads": threads,
        "delay": delay, "dalfox_timeout": dalfox_timeout,
        "output_dir": output_dir,
        "ai_enabled": ai_enabled, "ai_backend": ai_backend,
        "ai_model": ai_model, "ai_url": ai_url, "ai_key": ai_key,
    }
    _create_scan_entry(sid, target_url, scan_name, options)
    background_tasks.add_task(_run_url_scan, sid, target_url, scan_name, options)
    return {
        "success": True, "scan_id": sid,
        "message": "扫描已启动",
        "status_endpoint": f"/scan/status/{sid}",
        "results_endpoint": f"/scan/results/{sid}",
        "logs_endpoint": f"/scan/logs/{sid}",
    }


# ---------- Batch Scan from File ----------

@app.post("/scan/file")
async def scan_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    crawl: bool = True,
    level: int = 2,
    threads: int = 5,
    delay: int = 0,
    dalfox_timeout: int = 30,
    scan_name: Optional[str] = None,
    output_dir: str = "scan_results",
    ai_enabled: bool = False,
    ai_backend: Optional[str] = None,
    ai_model: Optional[str] = None,
    ai_url: Optional[str] = None,
    ai_key: Optional[str] = None,
):
    """Batch scan URLs from an uploaded text file (one URL per line)."""
    if not file.filename.endswith((".txt", ".csv")):
        raise HTTPException(400, "仅支持 .txt / .csv 文件")

    content = await file.read()
    urls = [u.strip() for u in content.decode("utf-8").strip().split("\n")
            if u.strip() and u.strip().startswith(("http://", "https://"))]
    if not urls:
        raise HTTPException(400, "文件中未找到有效 URL")

    sid = scan_name or f"batch_{int(time.time())}_{os.getpid()}"
    options = {
        "crawl": crawl, "level": level, "threads": threads,
        "delay": delay, "dalfox_timeout": dalfox_timeout,
        "output_dir": output_dir, "urls": urls, "batch": True,
        "ai_enabled": ai_enabled, "ai_backend": ai_backend,
        "ai_model": ai_model, "ai_url": ai_url, "ai_key": ai_key,
    }
    _create_scan_entry(sid, f"批量扫描 ({len(urls)} URLs)", scan_name, options)
    background_tasks.add_task(_run_batch_scan, sid, urls, options)
    return {
        "success": True, "scan_id": sid,
        "total_urls": len(urls),
        "message": f"批量扫描已启动，共 {len(urls)} 个 URL",
        "status_endpoint": f"/scan/status/{sid}",
        "results_endpoint": f"/scan/results/{sid}",
    }


# ---------- List Scans ----------

@app.get("/scans")
async def list_scans(status: Optional[str] = None):
    """List all scans (optionally filter by status)."""
    scans = list(scan_store.values())
    if status:
        scans = [s for s in scans if s["status"] == status]
    scans.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return [
        {
            "scan_id": s["scan_id"],
            "target_url": s["target_url"],
            "scan_name": s.get("scan_name", ""),
            "status": s["status"],
            "stage": s.get("stage", ""),
            "stage_label": s.get("stage_label", ""),
            "progress": s["progress"],
            "message": s.get("message", ""),
            "created_at": s.get("created_at", ""),
            "duration": s.get("duration"),
            "vulnerability_count": _count_vulns(s["scan_id"]) if s["status"] == "completed" else 0,
        }
        for s in scans
    ]


# ---------- Scan Status ----------

@app.get("/scan/status/{scan_id}")
async def get_scan_status(scan_id: str):
    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    return scan_store[scan_id]


# ---------- Scan Results ----------

@app.get("/scan/results/{scan_id}")
async def get_scan_results(scan_id: str):
    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    scan = scan_store[scan_id]
    if scan["status"] not in ("completed", "failed"):
        raise HTTPException(400, "扫描尚未完成")

    results_dir = Path(scan.get("options", {}).get("output_dir", "scan_results")) / scan_id
    detailed: Dict[str, Any] = {}
    if results_dir.exists():
        for fname in ("final_xss_results.json", "optimized_xss_results.json", "ai_analysis_results.json"):
            fpath = results_dir / fname
            if fpath.exists():
                try:
                    detailed[fname.replace(".json", "")] = json.loads(fpath.read_text(encoding="utf-8"))
                except Exception:
                    pass
    return {"scan_info": scan, "detailed_results": detailed}


# ---------- Scan Logs ----------

@app.get("/scan/logs/{scan_id}")
async def get_scan_logs(scan_id: str, tail: int = 200):
    if scan_id not in scan_logs:
        raise HTTPException(404, "扫描日志未找到")
    logs = list(scan_logs[scan_id])
    return {"scan_id": scan_id, "logs": logs[-tail:], "total": len(logs)}


# ---------- Download ----------

@app.get("/scan/download/{scan_id}")
async def download_scan_results(scan_id: str):
    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    scan = scan_store[scan_id]
    results_dir = Path(scan.get("options", {}).get("output_dir", "scan_results")) / scan_id
    if not results_dir.exists():
        raise HTTPException(404, "扫描结果文件未找到")
    zip_base = str(Path(tempfile.gettempdir()) / f"{scan_id}_results")
    shutil.make_archive(zip_base, "zip", results_dir)
    return FileResponse(
        zip_base + ".zip",
        media_type="application/zip",
        filename=f"{scan_id}_results.zip",
    )


# ---------- Cancel ----------

@app.post("/scan/cancel/{scan_id}")
async def cancel_scan(scan_id: str):
    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    scan = scan_store[scan_id]
    if scan["status"] not in ("started", "running"):
        raise HTTPException(400, "只能取消运行中的扫描")
    scan["status"] = "cancelled"
    scan["message"] = "扫描已取消"
    scan["completed_at"] = datetime.now().isoformat()
    scan["duration"] = round(time.time() - scan["started_at"], 2)
    return {"success": True, "message": "扫描已取消"}


# ---------- Delete ----------

@app.delete("/scan/{scan_id}")
async def delete_scan(scan_id: str):
    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    scan = scan_store[scan_id]
    if scan["status"] in ("started", "running"):
        raise HTTPException(400, "请先取消运行中的扫描再删除")
    results_dir = Path(scan.get("options", {}).get("output_dir", "scan_results")) / scan_id
    if results_dir.exists():
        shutil.rmtree(results_dir, ignore_errors=True)
    del scan_store[scan_id]
    scan_logs.pop(scan_id, None)
    return {"success": True, "message": "扫描已删除"}


# ============================================================================
# AI Analysis Endpoints
# ============================================================================

@app.get("/ai/config")
async def get_ai_config():
    """Get current AI analysis configuration."""
    if not AI_AVAILABLE:
        return {"available": False, "message": "AI analyzer module not installed"}
    config = load_ai_config()
    return {"available": True, "config": config.to_dict()}


@app.post("/ai/config")
async def update_ai_config_endpoint(config_data: Dict[str, Any]):
    """Update AI analysis configuration."""
    if not AI_AVAILABLE:
        raise HTTPException(400, "AI analyzer module not installed")
    try:
        config = AIAnalyzerConfig.from_dict(config_data)
        save_ai_config(config)
        return {"success": True, "config": config.to_dict()}
    except Exception as e:
        raise HTTPException(400, f"Invalid config: {e}")


@app.post("/ai/analyze/{scan_id}")
async def trigger_ai_analysis(scan_id: str):
    """Manually trigger AI analysis on a completed scan."""
    if not AI_AVAILABLE:
        raise HTTPException(400, "AI analyzer module not installed")
    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    scan = scan_store[scan_id]
    if scan["status"] != "completed":
        raise HTTPException(400, "只能对已完成的扫描进行 AI 分析")

    config = load_ai_config()
    if not config.enabled:
        config.enabled = True  # Force enable for manual trigger

    results_dir = Path(scan.get("options", {}).get("output_dir", "scan_results")) / scan_id

    # Find the scanner's output directory (may be nested for batch scans)
    if not results_dir.exists():
        raise HTTPException(404, "扫描结果目录未找到")

    # Pre-check: confirm scan has vulnerabilities worth analyzing
    for fname in ("optimized_xss_results.json", "final_xss_results.json"):
        fpath = results_dir / fname
        if fpath.exists():
            try:
                data = json.loads(fpath.read_text("utf-8"))
                if isinstance(data, list) and len(data) == 0:
                    raise HTTPException(400, "该扫描未发现漏洞，无需进行 AI 分析")
            except HTTPException:
                raise
            except Exception:
                pass
            break

    loop = asyncio.get_event_loop()

    try:
        scanner = await loop.run_in_executor(
            thread_pool,
            lambda: XSSAutomationTool(
                target_url=scan.get("target_url", ""),
                scan_name=scan_id,
                output_dir=scan.get("options", {}).get("output_dir", "scan_results"),
            ),
        )
        result = await loop.run_in_executor(
            thread_pool,
            scanner.run_ai_analysis,
            config,
        )
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    except Exception as e:
        logger.error(f"AI analysis failed for {scan_id}: {e}")
        raise HTTPException(500, f"AI analysis failed: {e}")

    if not result:
        raise HTTPException(500, "AI 分析未返回结果，请检查 AI 配置及网络连接")

    return {"success": True, "total_analyzed": result.get("total_analyzed", 0)}


# ============================================================================
# Background Scan Tasks
# ============================================================================

async def _progress_simulator(scan_id: str, from_pct: int, to_pct: int, stage: str, label: str):
    """Gradually nudge progress so the UI never appears frozen."""
    pct = from_pct
    while pct < to_pct:
        await asyncio.sleep(4)
        pct = min(pct + 1, to_pct - 1)
        if scan_id in scan_store and scan_store[scan_id]["status"] in ("started", "running"):
            scan_store[scan_id]["progress"] = pct
            scan_store[scan_id]["message"] = label


async def _run_url_scan(scan_id: str, target_url: str, scan_name: Optional[str], options: dict):
    """URL scan with smooth progress updates."""
    loop = asyncio.get_event_loop()
    log_handler = ScanLogCapture(scan_id)
    logging.getLogger().addHandler(log_handler)
    _sim_task: Optional[asyncio.Task] = None

    def _start_sim(from_p, to_p, stg, lbl):
        nonlocal _sim_task
        if _sim_task:
            _sim_task.cancel()
        _sim_task = asyncio.create_task(_progress_simulator(scan_id, from_p, to_p, stg, lbl))

    def _stop_sim():
        nonlocal _sim_task
        if _sim_task:
            _sim_task.cancel()
            _sim_task = None

    try:
        # Stage 1 — Initialise scanner
        _update_stage(scan_id, "initializing", 5, "正在初始化扫描器...")
        scanner = await loop.run_in_executor(
            thread_pool,
            lambda: XSSAutomationTool(
                target_url=target_url,
                scan_name=scan_name or scan_id,
                output_dir=options.get("output_dir", "scan_results"),
            ),
        )

        # Stage 2 — XSStrike URL scan (fast → slow ramp)
        _update_stage(scan_id, "xsstrike_scan", 12, "正在执行 XSStrike URL 扫描...")
        _start_sim(12, 37, "xsstrike_scan", "XSStrike URL 扫描进行中...")
        await loop.run_in_executor(
            thread_pool,
            scanner.run_xsstrike_url_scan,
            options.get("crawl", True),
            options.get("level", 2),
            options.get("threads", 5),
            options.get("delay", 0),
        )
        _stop_sim()
        _update_stage(scan_id, "xsstrike_scan", 37, "XSStrike 扫描阶段完成")

        # Stage 3 — Dalfox URL scan (longest stage — wide ramp)
        _update_stage(scan_id, "dalfox_url_scan", 40, "正在执行 Dalfox URL 扫描...")
        _start_sim(40, 63, "dalfox_url_scan", "Dalfox URL 扫描进行中...")
        await loop.run_in_executor(
            thread_pool,
            scanner.run_dalfox_url_scan,
            options.get("dalfox_timeout", 30),
            options.get("delay", 0),
        )
        _stop_sim()
        _update_stage(scan_id, "dalfox_url_scan", 63, "Dalfox URL 扫描阶段完成")

        # Stage 4 — Dalfox file scan
        _update_stage(scan_id, "dalfox_file_scan", 66, "正在执行 Dalfox 文件扫描...")
        _start_sim(66, 83, "dalfox_file_scan", "Dalfox 文件扫描进行中...")
        await loop.run_in_executor(
            thread_pool,
            scanner.run_dalfox_file_scan,
            options.get("dalfox_timeout", 30),
            options.get("delay", 0),
        )
        _stop_sim()
        _update_stage(scan_id, "dalfox_file_scan", 83, "Dalfox 文件扫描阶段完成")

        # Stage 5 — Merge & deduplicate
        _update_stage(scan_id, "merging", 86, "正在合并去重结果...")
        _start_sim(86, 92, "merging", "正在合并去重结果...")
        all_vulns = await loop.run_in_executor(thread_pool, scanner.merge_and_deduplicate_results)
        _stop_sim()

        stages = {
            "xsstrike_url_scan": True,
            "dalfox_url_scan": True,
            "dalfox_file_scan": True,
            "data_merge": True,
        }

        # Stage 6 — AI analysis (optional)
        ai_config = _build_ai_config(options)
        if ai_config and ai_config.enabled and AI_AVAILABLE:
            _update_stage(scan_id, "ai_analysis", 93, "正在进行 AI 智能分析...")
            _start_sim(93, 98, "ai_analysis", "AI 分析中...")
            try:
                ai_result = await loop.run_in_executor(
                    thread_pool,
                    scanner.run_ai_analysis,
                    ai_config,
                )
                stages["ai_analysis"] = ai_result is not None
            except Exception as e:
                logger.error(f"AI analysis failed: {e}")
                stages["ai_analysis"] = False
            _stop_sim()

        vuln_count = len(all_vulns) if all_vulns else 0
        scan_store[scan_id]["results"] = {
            "total_vulnerabilities": vuln_count,
            "stages": stages,
        }
        _finish_scan(scan_id, True)

    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")
        _stop_sim()
        _finish_scan(scan_id, False, str(e))
    finally:
        logging.getLogger().removeHandler(log_handler)


async def _run_batch_scan(scan_id: str, urls: List[str], options: dict):
    """Run batch scan for multiple URLs with progress tracking."""
    loop = asyncio.get_event_loop()
    log_handler = ScanLogCapture(scan_id)
    logging.getLogger().addHandler(log_handler)

    all_results: List[dict] = []
    total = len(urls)
    ai_config = _build_ai_config(options)

    try:
        for i, url in enumerate(urls):
            if scan_store[scan_id]["status"] == "cancelled":
                break

            pct = int(((i + 1) / total) * 95) + 3
            _update_stage(scan_id, "dalfox_url_scan", pct, f"正在扫描 ({i+1}/{total}): {url[:60]}...")

            try:
                scanner = await loop.run_in_executor(
                    thread_pool,
                    lambda u=url: XSSAutomationTool(
                        target_url=u,
                        scan_name=f"{scan_id}_url_{i+1}",
                        output_dir=options.get("output_dir", "scan_results"),
                    ),
                )
                result = await loop.run_in_executor(
                    thread_pool,
                    scanner.run_full_scan,
                    options.get("crawl", True),
                    options.get("level", 2),
                    options.get("threads", 5),
                    options.get("delay", 0),
                    options.get("dalfox_timeout", 30),
                    ai_config,
                )
                all_results.append({"url": url, "index": i + 1, "success": True, "results": result})
            except Exception as e:
                all_results.append({"url": url, "index": i + 1, "success": False, "error": str(e)})

        scan_store[scan_id]["results"] = {
            "total_urls": total,
            "successful": len([r for r in all_results if r["success"]]),
            "failed": len([r for r in all_results if not r["success"]]),
            "individual_results": all_results,
        }
        _finish_scan(scan_id, True)

    except Exception as e:
        _finish_scan(scan_id, False, str(e))
    finally:
        logging.getLogger().removeHandler(log_handler)


# ============================================================================
# Fix Store & Target Process Management
# ============================================================================
fix_store: Dict[str, dict] = {}        # fix_id → FixProposal.to_dict()
_target_proc: Optional[Any] = None     # subprocess.Popen for test target
_TARGET_PORT = 8888
_TARGET_SCRIPT = Path("test_target/vulnerable_app.py")


def _start_target() -> bool:
    """Start the local vulnerable test target server."""
    global _target_proc
    _stop_target()
    if not _TARGET_SCRIPT.exists():
        return False
    env = os.environ.copy()
    env["TARGET_PORT"] = str(_TARGET_PORT)
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    _target_proc = subprocess.Popen(
        [sys.executable, str(_TARGET_SCRIPT)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **kwargs,
    )
    import time as _t; _t.sleep(1.5)
    return _target_proc.poll() is None


def _stop_target():
    global _target_proc
    if _target_proc is not None:
        try:
            _target_proc.terminate()
            _target_proc.wait(timeout=3)
        except Exception:
            try:
                _target_proc.kill()
            except Exception:
                pass
        _target_proc = None


def _is_target_running() -> bool:
    return _target_proc is not None and _target_proc.poll() is None


# ============================================================================
# Fix Endpoints
# ============================================================================

@app.post("/fix/analyze")
async def fix_analyze(
    scan_id: str,
    vuln_index: int,
):
    """Generate an AI fix proposal for a specific vulnerability in a completed scan."""
    if not FIXER_AVAILABLE or not AI_AVAILABLE:
        raise HTTPException(400, "AI 修复模块未安装")

    if scan_id not in scan_store:
        raise HTTPException(404, "扫描任务未找到")
    scan = scan_store[scan_id]
    if scan["status"] != "completed":
        raise HTTPException(400, "只能对已完成的扫描生成修复方案")

    # Load vulnerabilities from results
    results_dir = Path(scan.get("options", {}).get("output_dir", "scan_results")) / scan_id
    vulns: list = []
    for fname in ("final_xss_results.json", "optimized_xss_results.json"):
        fpath = results_dir / fname
        if fpath.exists():
            try:
                data = json.loads(fpath.read_text("utf-8"))
                if isinstance(data, list):
                    vulns = data
                    break
            except Exception:
                pass

    if not vulns:
        raise HTTPException(404, "未找到漏洞数据，请先完成扫描")
    if vuln_index < 0 or vuln_index >= len(vulns):
        raise HTTPException(400, f"vuln_index 超出范围 (0-{len(vulns)-1})")

    config = load_ai_config()
    config.enabled = True

    loop = asyncio.get_event_loop()
    try:
        fixer = VulnerabilityFixer(config)
        proposal: FixProposal = await loop.run_in_executor(
            thread_pool,
            lambda: fixer.propose_fix(scan_id, vuln_index, vulns[vuln_index]),
        )
        fix_store[proposal.fix_id] = proposal.to_dict()
        return proposal.to_dict()
    except RuntimeError as exc:
        raise HTTPException(502, str(exc))
    except Exception as exc:
        logger.error("fix analyze failed: %s", exc)
        raise HTTPException(500, f"AI 修复分析失败: {exc}")


@app.post("/fix/apply/{fix_id}")
async def fix_apply(fix_id: str, background_tasks: BackgroundTasks):
    """Apply the fix to the source file and restart the test target."""
    if fix_id not in fix_store:
        raise HTTPException(404, "修复提案未找到")

    proposal_dict = fix_store[fix_id]
    if proposal_dict.get("status") == "applied":
        raise HTTPException(400, "该修复已经被应用过了")
    if proposal_dict.get("mode") != "whitebox":
        raise HTTPException(400, "黑盒模式修复只能查看代码示例，无法自动应用")

    config = load_ai_config()
    fixer = VulnerabilityFixer(config)

    # Reconstruct FixProposal from stored dict
    from vulnerability_fixer import FixProposal as FP
    proposal = FP(**{k: v for k, v in proposal_dict.items()})

    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(thread_pool, lambda: fixer.apply_fix(proposal))
        # Update store
        fix_store[fix_id] = proposal.to_dict()
        # Restart target in background if it's running
        if _is_target_running():
            background_tasks.add_task(_restart_target_bg)
        return result
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        logger.error("fix apply failed: %s", exc)
        raise HTTPException(500, f"应用修复失败: {exc}")


async def _restart_target_bg():
    """Background task: restart test target after fix applied."""
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(thread_pool, _start_target)


@app.post("/fix/verify/{fix_id}")
async def fix_verify(fix_id: str):
    """Re-scan the vulnerable URL to verify the fix was effective."""
    if fix_id not in fix_store:
        raise HTTPException(404, "修复提案未找到")

    proposal_dict = fix_store[fix_id]
    if proposal_dict.get("status") not in ("applied", "verified"):
        raise HTTPException(400, "请先应用修复，再进行验证")

    config = load_ai_config()
    fixer = VulnerabilityFixer(config)

    from vulnerability_fixer import FixProposal as FP
    proposal = FP(**{k: v for k, v in proposal_dict.items()})

    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(thread_pool, lambda: fixer.verify_fix(proposal))
        fix_store[fix_id] = proposal.to_dict()
        return result
    except Exception as exc:
        logger.error("fix verify failed: %s", exc)
        raise HTTPException(500, f"验证失败: {exc}")


@app.get("/fix/list")
async def fix_list(scan_id: Optional[str] = None):
    """List all fix proposals, optionally filtered by scan_id."""
    items = list(fix_store.values())
    if scan_id:
        items = [f for f in items if f.get("scan_id") == scan_id]
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return items


@app.get("/fix/{fix_id}")
async def fix_get(fix_id: str):
    if fix_id not in fix_store:
        raise HTTPException(404, "修复提案未找到")
    return fix_store[fix_id]


# ============================================================================
# Test Target Management Endpoints
# ============================================================================

@app.get("/target/info")
async def target_info():
    """Return test target status and URL."""
    running = _is_target_running()
    return {
        "running": running,
        "url": f"http://localhost:{_TARGET_PORT}" if running else None,
        "target_port": _TARGET_PORT,
        "source_exists": _TARGET_SCRIPT.exists(),
        "vulnerabilities": [
            {"path": "/xss/reflect", "param": "q",        "type": "反射型 XSS"},
            {"path": "/xss/attr",    "param": "name",      "type": "属性注入 XSS"},
            {"path": "/xss/stored",  "param": "comment",   "type": "存储型 XSS"},
            {"path": "/xss/dom",     "param": "#hash",     "type": "DOM XSS"},
            {"path": "/xss/json",    "param": "callback",  "type": "JSONP 注入"},
        ],
    }


@app.post("/target/start")
async def target_start():
    """Start the local test target server."""
    if not _TARGET_SCRIPT.exists():
        raise HTTPException(404, "靶场脚本不存在，请确认 test_target/vulnerable_app.py")
    if _is_target_running():
        return {"success": True, "message": "靶场已在运行", "url": f"http://localhost:{_TARGET_PORT}"}

    loop = asyncio.get_event_loop()
    ok = await loop.run_in_executor(thread_pool, _start_target)
    if ok:
        return {"success": True, "message": "靶场已启动", "url": f"http://localhost:{_TARGET_PORT}"}
    raise HTTPException(500, "靶场启动失败，请检查 Flask 是否已安装 (pip install flask)")


@app.post("/target/stop")
async def target_stop():
    """Stop the local test target server."""
    if not _is_target_running():
        return {"success": True, "message": "靶场未在运行"}
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(thread_pool, _stop_target)
    return {"success": True, "message": "靶场已停止"}


@app.post("/target/reset")
async def target_reset():
    """Reset the test target data (clears stored XSS comments)."""
    data_file = Path("test_target/data.json")
    data_file.write_text('{"comments": []}', "utf-8")

    # Also restore source file from backup if exists
    src = Path("test_target/vulnerable_app.py")
    bak = src.with_suffix(".py.bak")
    restored = False
    if bak.exists():
        src.write_text(bak.read_text("utf-8"), "utf-8")
        bak.unlink()
        restored = True
        # Restart target if running
        if _is_target_running():
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(thread_pool, _start_target)

    return {
        "success": True,
        "message": "数据已重置" + ("，源码已从备份恢复" if restored else ""),
        "source_restored": restored,
    }


# ============================================================================
# Shutdown
# ============================================================================
@app.on_event("shutdown")
async def shutdown_event():
    _stop_target()
    thread_pool.shutdown(wait=False)


# ============================================================================
# Main
# ============================================================================
if __name__ == "__main__":
    print("=" * 55)
    print("  Xsscaner API Server")
    print("=" * 55)
    print(f"  UI:   http://localhost:8000")
    print(f"  Docs: http://localhost:8000/docs")
    print("=" * 55)
    try:
        uvicorn.run("api_server:app", host="0.0.0.0", port=8000, log_level="info")
    finally:
        thread_pool.shutdown(wait=True)
