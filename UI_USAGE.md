# Xsscaner Web UI 使用指南

## 目录结构

```
Xsscaner/
├── api_server.py          # API 服务器（已修改，支持静态文件服务）
├── start_ui.py           # UI 快速启动脚本（新增）
├── templates/
│   └── index.html        # 主页面 HTML
├── static/
│   ├── css/
│   │   └── app.css      # 样式文件
│   └── js/
│       ├── api.js       # API 服务封装
│       ├── components.js # UI 组件
│       └── app.js       # 主应用逻辑
└── UI_USAGE.md          # 本文档
```

## 启动方式

### 方式 1：使用快速启动脚本（推荐）

```bash
python start_ui.py
```

该脚本会：
1. 检查依赖是否安装
2. 检查 UI 文件是否完整
3. 启动 API 服务器
4. 自动打开浏览器

### 方式 2：直接启动 API 服务器

```bash
python api_server.py
```

### 方式 3：使用 Docker

```bash
docker-compose up -d xsscaner-api
```

## 访问地址

启动后，在浏览器中访问：

- **Web UI**: http://localhost:8000
- **Swagger 文档**: http://localhost:8000/docs
- **ReDoc 文档**: http://localhost:8000/redoc

## 功能说明

### 1. 扫描配置区

#### 基础字段

| 字段 | 必填 | 说明 |
|------|------|------|
| 目标 URL | 是 | 要扫描的目标 URL，必须以 http:// 或 https:// 开头 |
| 扫描名称 | 否 | 自定义扫描任务名称，留空则自动生成 |
| 超时时间 | 否 | Dalfox 扫描超时时间（秒），默认 30 |

#### 扫描模式

- **基础扫描**：对单个 URL 进行快速扫描
- **爬虫增强扫描**：启用爬虫发现更多页面，可配置爬虫深度和线程数

#### 高级选项

- **输出目录**：指定扫描结果保存目录，默认 `scan_results`

### 2. 命令预览栏

实时显示当前配置等价的 CLI 命令，方便理解参数映射关系。

### 3. 快捷预设

- **基础扫描**：一键填充单 URL 快速扫描参数
- **爬虫增强扫描**：一键填充爬虫深度扫描参数（level=2, threads=5）

### 4. 运行状态区

显示当前运行中的扫描任务，包括：
- 扫描目标 URL
- 实时进度条
- 当前状态消息

### 5. 结果展示区

#### 统计卡片

- 高危漏洞数量
- 中危漏洞数量
- 低危漏洞数量
- 总计漏洞数量

#### 漏洞明细表

| 列名 | 说明 |
|------|------|
| 序号 | 漏洞编号 |
| URL | 发现漏洞的 URL |
| 参数 | 存在漏洞的参数名 |
| 风险等级 | HIGH/MEDIUM/LOW |
| Payload | 检测到的 XSS Payload |
| 来源 | XSStrike 或 Dalfox |

#### 报告下载

点击「下载报告」按钮，下载该扫描的完整结果（ZIP 格式）。

## CLI 参数映射

| CLI 参数 | UI 字段 | 默认值 |
|----------|---------|--------|
| `-u, --url` | 目标 URL | 必填 |
| `--scan-name` | 扫描名称 | 自动生成 |
| `--crawl` | 扫描模式 | 基础扫描 (false) |
| `--level` | 爬虫深度 | 2 |
| `--threads` | 线程数 | 5 |
| `--dalfox-timeout` | 超时时间 | 30 |
| `--output-dir` | 输出目录 | scan_results |

## 使用示例

### 示例 1：基础扫描

**等价命令**:
```bash
python Xsscaner.py -u http://testphp.vulnweb.com/listproducts.php?cat=1
```

**UI 操作**:
1. 选择「基础扫描」模式
2. 输入目标 URL
3. 点击「创建扫描」

### 示例 2：爬虫增强扫描

**等价命令**:
```bash
python Xsscaner.py -u http://testphp.vulnweb.com --crawl --level 2 --threads 5
```

**UI 操作**:
1. 点击「爬虫增强扫描」预设按钮
2. 根据需要调整爬虫深度和线程数
3. 点击「创建扫描」

## 演示模式技巧

1. **投屏分辨率**: 1366x768 效果最佳
2. **字体大小**: 界面已针对演示优化，关键信息清晰可见
3. **对比演示**: 可以同时打开 CLI 和 UI，展示参数一致性
4. **实时反馈**: 扫描进度条实时更新，展示扫描过程

## 常见问题

### Q: UI 无法加载？

检查以下项目：
1. 确保 `templates/` 和 `static/` 目录存在
2. 确保 `api_server.py` 已更新为最新版本
3. 检查浏览器控制台是否有错误信息

### Q: API 状态显示离线？

1. 确保 API 服务器正在运行
2. 检查浏览器是否能访问 http://localhost:8000/health
3. 检查防火墙设置

### Q: 扫描启动后没有响应？

1. 查看浏览器控制台是否有错误
2. 检查 API 服务器日志
3. 确保目标 URL 可以访问

### Q: 如何清除扫描记录？

点击结果区域的「清空」按钮即可清除所有已保存的扫描结果。

## 技术支持

如有问题，请检查：
1. Python 版本 >= 3.7
2. 已安装 fastapi, uvicorn
3. 浏览器支持 ES6+ (Chrome, Firefox, Edge 等现代浏览器)
