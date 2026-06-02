"""
XSS 漏洞靶场 - 用于 AI 自动修复功能测试
端口: 8888 (可通过环境变量 TARGET_PORT 修改)

包含 5 种 XSS 漏洞类型:
  1. 反射型 XSS  - GET /xss/reflect?q=<payload>
  2. 属性注入 XSS - GET /xss/attr?name=<payload>
  3. 存储型 XSS  - POST /xss/stored  (评论区)
  4. DOM XSS    - GET /xss/dom  (JS 读取 location.hash)
  5. JSONP 注入  - GET /xss/json?callback=<payload>

管理接口:
  GET /reset   - 清空存储型 XSS 数据
  GET /source  - 查看源码（供白盒修复使用）
"""

import json
import os
import sys
from pathlib import Path

try:
    from flask import Flask, request, redirect, jsonify
except ImportError:
    print("请先安装 Flask: pip install flask")
    sys.exit(1)

app = Flask(__name__)
TARGET_PORT = int(os.environ.get("TARGET_PORT", 8888))
DB_FILE = Path(__file__).parent / "data.json"


# ─── 数据库辅助 ────────────────────────────────────────────────

def _load_db():
    if DB_FILE.exists():
        try:
            return json.loads(DB_FILE.read_text("utf-8"))
        except Exception:
            pass
    return {"comments": []}


def _save_db(data):
    DB_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")


# ─── 首页 ──────────────────────────────────────────────────────

@app.route("/")
def index():
    return (
        "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>XSS 靶场</title>"
        "<style>"
        "body{font-family:monospace;background:#1a1a2e;color:#e0e0e0;padding:2rem;max-width:800px;margin:0 auto}"
        "h1{color:#e94560;margin-bottom:.5rem}"
        "p{color:#a0a0b0;margin-bottom:1.5rem}"
        "a{color:#00d4ff;text-decoration:none}"
        ".card{background:#16213e;padding:.75rem 1rem;margin:.4rem 0;border-left:3px solid #e94560;border-radius:4px}"
        ".badge{background:#e94560;color:#fff;font-size:.65rem;padding:.1rem .35rem;border-radius:3px;margin-left:.5rem;vertical-align:middle}"
        "code{background:#0f3460;padding:.1rem .3rem;border-radius:3px;font-size:.85rem}"
        ".reset-link{display:inline-block;margin-top:1rem;color:#ff6b6b}"
        "</style></head>"
        "<body>"
        "<h1>XSS 漏洞靶场</h1>"
        "<p>AI 自动修复功能测试靶场 — 包含 5 种 XSS 漏洞类型</p>"
        "<div class='card'>"
        "  <a href='/xss/reflect?q=hello'>/xss/reflect?q=</a>"
        "  <span class='badge'>反射型 XSS</span>"
        "  — 参数 <code>q</code>"
        "</div>"
        "<div class='card'>"
        "  <a href='/xss/attr?name=test'>/xss/attr?name=</a>"
        "  <span class='badge'>属性注入 XSS</span>"
        "  — 参数 <code>name</code>"
        "</div>"
        "<div class='card'>"
        "  <a href='/xss/stored'>/xss/stored</a>"
        "  <span class='badge'>存储型 XSS</span>"
        "  — 评论区（POST 提交）"
        "</div>"
        "<div class='card'>"
        "  <a href='/xss/dom'>/xss/dom</a>"
        "  <span class='badge'>DOM XSS</span>"
        "  — hash 参数 <code>#&lt;payload&gt;</code>"
        "</div>"
        "<div class='card'>"
        "  <a href='/xss/json?callback=func'>/xss/json?callback=</a>"
        "  <span class='badge'>JSONP 注入</span>"
        "  — 参数 <code>callback</code>"
        "</div>"
        "<a class='reset-link' href='/reset'>重置所有存储数据</a>"
        "</body></html>"
    )


# ─── 1. 反射型 XSS ────────────────────────────────────────────

@app.route("/xss/reflect")
def xss_reflect():
    q = request.args.get("q", "")
    # [VULN:REFLECT] 未对 q 进行 HTML 编码，直接拼入响应
    return (
        f"<!DOCTYPE html><html><head><meta charset='UTF-8'><title>搜索</title></head>"
        f"<body>"
        f"<h2>搜索结果：{q}</h2>"
        f"<form method='GET' action='/xss/reflect'>"
        f"<input name='q' value='{q}' placeholder='搜索内容'>"
        f"<button type='submit'>搜索</button>"
        f"</form>"
        f"</body></html>"
    )


# ─── 2. 属性注入 XSS ──────────────────────────────────────────

@app.route("/xss/attr")
def xss_attr():
    name = request.args.get("name", "")
    # [VULN:ATTR] 未对 name 进行 HTML 编码，插入 HTML 属性及文本节点
    return (
        f"<!DOCTYPE html><html><head><meta charset='UTF-8'><title>用户资料</title></head>"
        f"<body>"
        f"<h2>欢迎，{name}</h2>"
        f"<input type='text' value='{name}' placeholder='用户名'>"
        f"</body></html>"
    )


# ─── 3. 存储型 XSS ────────────────────────────────────────────

@app.route("/xss/stored", methods=["GET", "POST"])
def xss_stored():
    db = _load_db()

    if request.method == "POST":
        comment = request.form.get("comment", "")
        # [VULN:STORED] 评论内容未过滤，直接存入数据库
        db["comments"].append({"user": "anonymous", "text": comment})
        _save_db(db)
        return redirect("/xss/stored")

    comments_html = ""
    for c in db["comments"]:
        # [VULN:STORED] 读取时未转义，直接渲染为 HTML
        comments_html += f"<div class='comment'><b>{c['user']}</b>: {c['text']}</div>"

    return (
        f"<!DOCTYPE html><html><head><meta charset='UTF-8'><title>评论区</title>"
        f"<style>.comment{{padding:.4rem 0;border-bottom:1px solid #ddd}}</style></head>"
        f"<body>"
        f"<h2>评论区</h2>"
        f"<form method='POST' action='/xss/stored'>"
        f"<input name='comment' placeholder='发表评论...' style='width:300px;padding:.3rem'>"
        f"<button type='submit'>提交</button>"
        f"</form>"
        f"<hr>"
        f"<div id='comments'>{comments_html}</div>"
        f"</body></html>"
    )


# ─── 4. DOM XSS ───────────────────────────────────────────────

@app.route("/xss/dom")
def xss_dom():
    # [VULN:DOM] 客户端 JS 将 location.hash 直接写入 innerHTML
    return (
        "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>个人主页</title></head>"
        "<body>"
        "<h2>个人主页</h2>"
        "<div id='welcome'></div>"
        "<script>"
        "// [VULN:DOM] 直接将 hash 写入 innerHTML，存在 DOM XSS\n"
        "var name = decodeURIComponent(location.hash.slice(1));\n"
        "document.getElementById('welcome').innerHTML = '欢迎，' + name;\n"
        "</script>"
        "</body></html>"
    )


# ─── 5. JSONP 注入 ────────────────────────────────────────────

@app.route("/xss/json")
def xss_jsonp():
    callback = request.args.get("callback", "callback")
    data = {"user": "admin", "role": "user"}
    # [VULN:JSONP] callback 参数未做合法性验证，可注入任意 JS
    return (
        f"{callback}({json.dumps(data)})",
        200,
        {"Content-Type": "application/javascript"},
    )


# ─── 重置 ─────────────────────────────────────────────────────

@app.route("/reset")
def reset_data():
    _save_db({"comments": []})
    return jsonify({"success": True, "message": "数据已重置"})


# ─── 源码查看（供白盒修复使用） ────────────────────────────────

@app.route("/source")
def view_source():
    src = Path(__file__).read_text("utf-8")
    return src, 200, {"Content-Type": "text/plain; charset=utf-8"}


# ─── 入口 ─────────────────────────────────────────────────────

if __name__ == "__main__":
    print(f"[靶场] 启动于 http://localhost:{TARGET_PORT}")
    print(f"[靶场] 含 5 种 XSS 漏洞：/xss/reflect  /xss/attr  /xss/stored  /xss/dom  /xss/json")
    print(f"[靶场] 按 Ctrl+C 停止")
    app.run(host="0.0.0.0", port=TARGET_PORT, debug=False)
