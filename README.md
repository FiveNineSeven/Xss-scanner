# Xsscaner — XSS 漏洞自动化扫描与 AI 修复工具

集成 XSStrike + Dalfox 双引擎的 XSS 漏洞扫描工具，内置 **AI 智能修复**功能，支持一键定位漏洞代码、生成补丁、验证修复效果。提供可视化 Web UI，无需命令行即可完成完整测试流程。

---

## 目录

- [功能概览](#功能概览)
- [环境要求](#环境要求)
- [安装步骤](#安装步骤)
- [启动与运行](#启动与运行)
- [Web UI 使用说明](#web-ui-使用说明)
  - [扫描目标](#1-扫描目标)
  - [扫描模式说明](#2-扫描模式说明)
  - [查看结果](#3-查看结果)
  - [AI 分析](#4-ai-分析)
  - [AI 修复漏洞](#5-ai-修复漏洞)
  - [使用内置靶场](#6-使用内置靶场)
- [AI 功能配置](#ai-功能配置)
- [项目结构](#项目结构)
- [常见问题](#常见问题)
- [免责声明](#免责声明)

---

## 功能概览

| 功能 | 说明 |
|------|------|
| **双引擎扫描** | XSStrike（智能变异）+ Dalfox（高速验证）组合扫描 |
| **爬虫模式** | 自动爬取站点所有链接，全面发现注入点 |
| **AI 分析** | 调用大模型对漏洞进行危害分析和利用场景说明 |
| **AI 自动修复** | AI 读取源代码，生成 diff 补丁，一键应用并验证 |
| **内置靶场** | 内置含 5 种 XSS 漏洞类型的 Flask 测试靶场 |
| **Web UI** | 可视化界面，实时进度、结果展示、历史记录 |
| **扫描历史** | 所有扫描结果持久化保存，随时回溯 |

---

## 环境要求

| 组件 | 版本要求 | 说明 |
|------|----------|------|
| Python | **3.8 及以上** | 推荐 3.10 / 3.12 |
| 操作系统 | Windows / Linux / macOS | Windows 已内置 `dalfox.exe` |
| 网络 | 可访问 DeepSeek / Ollama | 仅 AI 功能需要 |

> **注意**：`dalfox` 和 `XSStrike` 已内置在项目中，无需单独安装。

---

## 安装步骤

### 第一步：确认 Python 版本

```bash
python --version
# 或
python3 --version
```

需要 **3.8 或以上**。如果版本不满足，请从 [python.org](https://www.python.org/downloads/) 下载安装。

---

### 第二步：安装 Python 依赖包

在项目根目录下执行：

```bash
pip install requests beautifulsoup4 colorama psutil httpx
pip install fastapi uvicorn[standard] python-multipart
pip install flask
```

或一次安装全部：

```bash
pip install requests beautifulsoup4 colorama psutil httpx fastapi "uvicorn[standard]" python-multipart flask
```

> **Windows 用户**：如果 `pip` 找不到，尝试 `python -m pip install ...`

---

### 第三步：（可选）配置 AI 功能

AI 功能默认使用 DeepSeek API，需要在 `ai_config.json` 中填写 API Key：

```json
{
  "enabled": true,
  "backend": "api",
  "api": {
    "base_url": "https://api.deepseek.com/v1",
    "api_key": "你的DeepSeek API Key",
    "model": "deepseek-chat",
    "timeout": 300
  }
}
```

- DeepSeek API Key 申请地址：https://platform.deepseek.com
- 如果使用本地 Ollama，将 `backend` 改为 `"ollama"`，并确保 Ollama 服务运行在 `http://localhost:11434`

不配置 AI 也可以正常使用扫描功能，只有 AI 分析和 AI 修复需要。

---

### 第四步：（Linux/macOS）给 dalfox 添加执行权限

```bash
chmod +x dalfox/dalfox
```

Windows 不需要此步骤，已内置 `dalfox/dalfox.exe`。

---

## 启动与运行

### 启动主服务（API + Web UI）

```bash
python api_server.py
```

启动成功后终端显示：

```
INFO:     Uvicorn running on http://0.0.0.0:8000
```

打开浏览器访问：**http://localhost:8000**

---

### 启动内置靶场（可选，用于测试 AI 修复功能）

```bash
python test_target/vulnerable_app.py
```

靶场运行在 **http://localhost:8888**，包含 5 种 XSS 漏洞供测试。

> 也可以在 Web UI 右下角点击 **⊙ 靶场** 按钮一键启动/停止靶场。

---

## Web UI 使用说明

### 1. 扫描目标

打开 http://localhost:8000，在顶部输入框填写目标 URL：

```
http://localhost:8888/xss/reflect?q=test
```

点击 **开始扫描** 按钮，右侧实时显示扫描进度。

**扫描名称**（可选）：给本次扫描起一个便于识别的名字，留空则自动生成。

---

### 2. 扫描模式说明

#### 普通扫描（默认）

直接测试你提供的 URL 及其参数，速度快，适合已知有参数的 URL：

```
http://example.com/search?q=test     ← 只测试 q 参数
```

#### 爬虫模式（Crawl）

以目标 URL 为起点，**自动爬取整个网站**的所有链接和表单，逐一测试：

```
http://example.com/                  ← 自动发现 /search、/login、/comment 等所有页面
```

适合不知道哪里有漏洞、需要全面检测的场景。

**爬虫相关参数：**

| 参数 | 说明 | 建议值 |
|------|------|--------|
| **爬取深度 (Level)** | 从起始页往下爬几层链接 | 小站点 2-3，大站点 1 |
| **线程数 (Threads)** | 并发测试数量 | 网络好用 5，普通用 3 |
| **超时 (Timeout)** | 每个请求等待秒数 | 30-60 秒 |

> **靶场爬虫示例**：扫描 `http://localhost:8888` 并开启爬虫，可自动发现 `/xss/reflect`、`/xss/stored`、`/xss/attr` 等全部漏洞端点。

---

### 3. 查看结果

扫描完成后，右侧面板显示：

- **漏洞统计**：发现漏洞总数、高危/中危/低危数量
- **漏洞列表**：每条记录包含触发 URL、注入参数、有效 Payload、来源工具
- **下载报告**：点击下载按钮获取 ZIP 格式完整报告

**为什么同一个参数有很多条记录？**

扫描器会用 10~20 种不同的 payload 测试每个注入点，每个成功的 payload 独立记录一条。它们本质上是**同一个漏洞的多种利用方式**，修复根因（添加转义）后全部同时消失。

---

### 4. AI 分析

扫描完成后，点击 **Re-analyze（AI 分析）** 按钮：

- AI 读取所有漏洞，分析危害等级和利用场景
- 生成可读性强的安全分析报告
- 结果保存在 `scan_results/<扫描名>/ai_analysis_results.json`

> 需要先在 `ai_config.json` 配置有效的 API Key。

---

### 5. AI 修复漏洞

这是本工具的核心功能，支持对**本机目标**（localhost）进行白盒自动修复。

**操作步骤：**

1. 扫描到漏洞后，在漏洞列表每一行右侧点击 **AI 修复** 按钮
2. AI 自动读取目标源代码，定位漏洞所在行
3. 弹出 Diff 面板，左侧显示有漏洞的原始代码，右侧显示修复后的代码
4. 确认修复方案后，点击 **应用修复**
5. 点击 **验证修复** 自动重新请求该 URL，确认漏洞是否消失
6. 再次扫描，结果应显示 0 个漏洞

**修复模式说明：**

| 模式 | 适用场景 | 能否自动应用 |
|------|----------|-------------|
| **白盒模式** | 目标运行在 localhost，可读取源代码 | ✅ 可以 |
| **黑盒模式** | 目标是外部网站，无法读取源代码 | ❌ 仅展示修复建议 |

---

### 6. 使用内置靶场

内置靶场（`test_target/vulnerable_app.py`）包含 5 种 XSS 漏洞，专为测试 AI 修复功能设计：

| 路径 | 漏洞类型 | 说明 |
|------|----------|------|
| `/xss/reflect?q=<payload>` | 反射型 XSS | GET 参数直接注入页面 |
| `/xss/attr?name=<payload>` | 属性注入 XSS | 参数注入 HTML 属性 |
| `/xss/stored` | 存储型 XSS | 评论内容未转义，持久存储 |
| `/xss/dom` | DOM XSS | JS 将 hash 值写入 innerHTML |
| `/xss/json?callback=<payload>` | JSONP 注入 | callback 参数未验证 |

**完整测试流程：**

```
1. 启动靶场  →  右下角靶场按钮 → 启动靶场
2. 填入目标  →  扫描框点"使用靶场 URL"自动填入
3. 开始扫描  →  点击"开始扫描"
4. AI 修复   →  漏洞列表点"AI 修复"→ 查看 Diff → 应用
5. 验证修复  →  点"验证修复"或重新扫描
```

---

## AI 功能配置

配置文件：`ai_config.json`（项目根目录）

### 使用 DeepSeek API（推荐）

```json
{
  "enabled": true,
  "backend": "api",
  "api": {
    "base_url": "https://api.deepseek.com/v1",
    "api_key": "sk-xxxxxxxxxxxxxxxxxxxxxxxx",
    "model": "deepseek-chat",
    "timeout": 300
  },
  "language": "zh",
  "max_tokens": 8192
}
```

### 使用 OpenAI API

```json
{
  "enabled": true,
  "backend": "api",
  "api": {
    "base_url": "https://api.openai.com/v1",
    "api_key": "sk-xxxxxxxxxxxxxxxxxxxxxxxx",
    "model": "gpt-4o",
    "timeout": 120
  }
}
```

### 使用本地 Ollama（离线模式）

先安装 Ollama 并拉取模型：

```bash
# 安装 Ollama: https://ollama.com
ollama pull qwen2.5:7b
```

然后配置：

```json
{
  "enabled": true,
  "backend": "ollama",
  "ollama": {
    "base_url": "http://localhost:11434",
    "model": "qwen2.5:7b",
    "timeout": 120
  }
}
```

> **提示**：修改 `ai_config.json` 无需重启服务，下次 AI 调用时自动读取新配置。

---

## 项目结构

```
Xss/
├── api_server.py           # 主服务：FastAPI + Web UI 后端
├── Xsscaner.py             # 扫描核心逻辑（XSStrike + Dalfox 编排）
├── ai_analyzer.py          # AI 分析模块（漏洞危害分析）
├── vulnerability_fixer.py  # AI 修复模块（代码定位 + 补丁生成）
├── ai_config.json          # AI 配置（API Key、模型等）
│
├── test_target/
│   └── vulnerable_app.py   # 内置 Flask 漏洞靶场（端口 8888）
│
├── XSStrike/               # XSStrike 扫描引擎（已内置）
├── dalfox/
│   ├── dalfox             # Linux/macOS 二进制
│   └── dalfox.exe         # Windows 二进制（已内置）
│
├── static/                 # Web UI 前端资源（JS / CSS）
├── templates/              # HTML 模板
│
├── scan_results/           # 扫描结果存储目录（自动生成）
│   └── <扫描名>/
│       ├── final_xss_results.json      # 最终漏洞列表
│       ├── optimized_xss_results.json  # 去重优化后的结果
│       ├── scan_summary.txt            # 扫描摘要
│       ├── ai_analysis_results.json    # AI 分析结果（如有）
│       └── ai_report.txt              # AI 分析报告（如有）
│
├── requirements.txt        # 基础依赖
├── requirements_docker.txt # 完整依赖（含 API 服务器）
└── README.md               # 本文件
```

---

## 常见问题

### Q：安装后运行 `python api_server.py` 提示缺少模块？

确认安装了全部依赖：

```bash
pip install requests beautifulsoup4 colorama psutil httpx fastapi "uvicorn[standard]" python-multipart flask
```

如果 pip 无法找到，用 `python -m pip install ...`。

---

### Q：`8000` 端口被占用怎么办？

修改 `api_server.py` 最后几行的端口号，或：

```bash
# Windows：查看占用进程
netstat -ano | findstr :8000

# 临时使用其他端口（需修改 api_server.py 中的 port=8000）
```

---

### Q：靶场启动后扫描没有发现漏洞？

1. 确认靶场正在运行（浏览器访问 `http://localhost:8888` 能看到页面）
2. 扫描 URL 填写带参数的地址，例如 `http://localhost:8888/xss/reflect?q=test`
3. 或者开启爬虫模式扫描整个 `http://localhost:8888`

---

### Q：AI 修复点击后转圈很久？

- 检查 `ai_config.json` 中 API Key 是否正确
- 检查网络是否能访问 DeepSeek API（`https://api.deepseek.com`）
- 使用 Ollama 时确认 Ollama 服务已启动：`ollama serve`

---

### Q：修复后再次扫描仍然显示"No results yet"？

"No results yet" 表示**扫描完成且未发现漏洞**，这是修复成功的预期结果，不是错误。

---

### Q：Re-analyze 提示"该扫描未发现漏洞"？

说明该扫描没有找到任何 XSS 漏洞，无需 AI 分析。请先扫描一个有漏洞的目标（如靶场）。

---

### Q：什么情况适合用爬虫模式，什么情况不适合？

| 情况 | 推荐模式 |
|------|----------|
| 只测试某一个已知参数 | 普通扫描，速度快 |
| 不清楚哪个页面有漏洞 | 爬虫模式，全面扫描 |
| 目标是大型网站 | 爬虫模式 + Level 1，避免过慢 |
| 本地靶场全量测试 | 爬虫模式 + Level 2 |

---

## 免责声明

本工具仅供**已获授权的安全测试**使用。

- 请确保你已获得目标系统所有者的书面测试授权
- 禁止用于任何未经授权的渗透测试或攻击行为
- 使用者须对自己的行为承担全部法律责任
- 开发者不对任何滥用行为承担责任
