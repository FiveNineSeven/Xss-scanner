# Xsscaner - XSS 漏洞自动化扫描工具

一个集成了 XSStrike 和 Dalfox 的 XSS 漏洞自动化扫描工具，提供命令行和 HTTP API 两种使用方式，支持 Docker 容器化部署。

## 目录

- [功能特性](#功能特性)
- [安装部署](#安装部署)
  - [本地部署](#本地部署)
  - [Docker 部署](#docker-部署)
- [使用方法](#使用方法)
  - [命令行使用](#命令行使用)
  - [HTTP API 使用](#http-api-使用)
- [输入输出示例](#输入输出示例)
- [故障排除](#故障排除)
- [常见问题](#常见问题)

## 功能特性

- **三种扫描模式**: URL 扫描、爬虫发现、组合扫描
- **HTTP API**: 提供 RESTful API 接口，支持异步扫描和结果查询
- **详细报告**: 生成 JSON、TXT 等多种格式的扫描报告
- **Docker 支持**: 提供完整的 Docker 容器化部署方案
- **自动化文档**: FastAPI 自动生成 Swagger UI 和 ReDoc 文档
- **假阳性过滤**: 内置智能过滤机制，减少误报
- **批量处理**: 支持大规模 URL 批量扫描

## 安装部署

### 本地部署

#### 系统要求

- **Python**: 3.7 或更高版本
- **操作系统**: Windows、Linux 或 macOS

#### 安装步骤

1. **下载并解压**

   ```bash
   cd Xsscaner
   ```

2. **安装 Python 依赖**

   ```bash
   pip install -r requirements.txt
   ```

3. **安装 API 服务器依赖（可选）**

   ```bash
   pip install -r requirements_docker.txt
   ```

4. **确保工具权限**

   ```bash
   chmod +x dalfox/dalfox
   ```

5. **测试安装**
   ```bash
   python Xsscaner.py -u http://testphp.vulnweb.com/listproducts.php?cat=1
   ```

### Docker 部署

#### 系统要求

- **Docker**: 20.x 或更高版本
- **Docker Compose**: 1.29.x 或更高版本

#### 快速启动

1. **构建并启动容器**

   ```bash
   docker-compose up -d
   ```

2. **仅启动 API 服务**

   ```bash
   docker-compose up -d xsscaner-api
   ```

3. **生产环境部署（包含 Nginx）**
   ```bash
   docker-compose --profile production up -d
   ```

#### 手动 Docker 构建

```bash
# 构建镜像
docker build -t xsscaner-api .

# 运行容器
docker run -d -p 8000:8000 -v $(pwd)/scan_results:/app/scan_results xsscaner-api

# CLI 模式使用
docker run --rm -v $(pwd)/results:/app/scan_results xsscaner-api python Xsscaner.py -u http://target.com
```

## 使用方法

### Web UI 使用（推荐）

#### 启动 API 服务器

**本地启动**:

```bash
python api_server.py
```

**Docker 启动**:

```bash
docker-compose up -d xsscaner-api
```

#### 访问 Web UI

服务启动后，在浏览器中访问：

- **Web UI 主页**: `http://localhost:8000` 或 `http://localhost:8000/ui`
- **API 文档 (Swagger)**: `http://localhost:8000/docs`
- **API 文档 (ReDoc)**: `http://localhost:8000/redoc`

#### Web UI 功能

1. **扫描配置**
   - 输入目标 URL（必填）
   - 选择扫描模式：基础扫描 / 爬虫增强扫描
   - 配置爬虫深度、线程数、超时时间等参数
   - 实时预览等价的 CLI 命令

2. **快捷预设**
   - 点击「基础扫描」快速填充单 URL 扫描参数
   - 点击「爬虫增强扫描」快速填充爬虫扫描参数

3. **扫描监控**
   - 实时查看扫描进度
   - 查看当前扫描状态和日志

4. **结果查看**
   - 漏洞统计（高危/中危/低危/总计）
   - 漏洞明细表格（URL、参数、Payload、来源）
   - 下载完整扫描报告（ZIP 格式）

#### 演示模式说明

Web UI 界面专为演示设计，在 1366x768 分辨率下投屏效果最佳。

**演示流程示例**：

1. 点击「爬虫增强扫描」预设按钮
2. 修改目标 URL 为实际测试目标
3. 点击「创建扫描」
4. 观察实时进度条和状态更新
5. 扫描完成后查看漏洞统计和明细表
6. 点击「下载报告」获取完整结果

### 命令行使用

#### 基本命令格式

```bash
python Xsscaner.py -u <目标URL> [选项]
```

#### 参数说明

| 参数               | 说明             | 默认值       |
| ------------------ | ---------------- | ------------ |
| `-u, --url`        | 目标 URL（必需） | -            |
| `--scan-name`      | 扫描任务名称     | scan\_时间戳 |
| `--crawl`          | 启用爬虫模式     | False        |
| `--level`          | 爬虫深度         | 1            |
| `--threads`        | 线程数           | 3            |
| `--output-dir`     | 输出目录         | scan_results |
| `--dalfox-options` | Dalfox 额外参数  | -            |

#### 使用示例

```bash
# 基本扫描
python Xsscaner.py -u http://target.com

# 指定扫描名称
python Xsscaner.py -u http://target.com --scan-name target_test

# 深度爬虫扫描
python Xsscaner.py -u http://target.com --crawl --level 2 --threads 5

# 自定义输出目录
python Xsscaner.py -u http://target.com --output-dir custom_results
```

### HTTP API 使用

#### 启动 API 服务

**本地启动**:

```bash
python api_server.py
```

**Docker 启动**:

```bash
docker-compose up -d xsscaner-api
```

服务启动后，API 将在以下地址可用：

- **API 基础地址**: `http://localhost:8000`
- **Swagger UI 文档**: `http://localhost:8000/docs`
- **ReDoc 文档**: `http://localhost:8000/redoc`

#### API 端点

##### 1. 健康检查

**请求**:

```http
GET /health
```

**响应**:

```json
{
  "status": "healthy",
  "service": "Xsscaner API",
  "version": "1.0.0",
  "timestamp": "2023-XX-XXTXX:XX:XX"
}
```

##### 2. URL 扫描

**请求**:

```http
POST /scan/url
Content-Type: application/json

{
  "target_url": "http://target.com/page.php?param=value",
  "crawl": true,
  "level": 2,
  "threads": 5,
  "timeout": 30
}
```

**使用 curl 示例**:

```bash
curl -X POST "http://localhost:8000/scan/url" \
     -H "Content-Type: application/json" \
     -d '{
       "target_url": "http://testphp.vulnweb.com/listproducts.php?cat=1",
       "crawl": true,
       "level": 2
     }'
```

**响应**:

```json
{
  "success": true,
  "scan_id": "scan_1693123456_1234",
  "message": "Scan started successfully",
  "status_endpoint": "/scan/status/scan_1693123456_1234",
  "results_endpoint": "/scan/results/scan_1693123456_1234"
}
```

##### 3. 文件批量扫描

**请求**:

```http
POST /scan/file
Content-Type: multipart/form-data

文件字段名: file
文件内容: URL列表文件（每行一个URL）
```

**使用 curl 示例**:

```bash
curl -X POST "http://localhost:8000/scan/file" \
     -F "file=@urls.txt" \
     -F "crawl=true" \
     -F "level=2"
```

##### 4. 查询扫描状态

**请求**:

```http
GET /scan/status/{scan_id}
```

**响应**:

```json
{
  "scan_id": "scan_1693123456_1234",
  "target_url": "http://target.com",
  "status": "running",
  "progress": 45,
  "message": "Scanning in progress...",
  "created_at": "2023-XX-XXTXX:XX:XX"
}
```

##### 5. 获取扫描结果

**请求**:

```http
GET /scan/results/{scan_id}
```

##### 6. 下载结果文件

**请求**:

```http
GET /scan/download/{scan_id}
```

**响应**: ZIP 文件下载

**使用 Python requests 示例**:

```python
import requests
import time

# 启动扫描
response = requests.post('http://localhost:8000/scan/url', json={
    'target_url': 'http://testphp.vulnweb.com/listproducts.php?cat=1',
    'crawl': True,
    'level': 2
})

scan_data = response.json()
scan_id = scan_data['scan_id']

# 查询状态直到完成
while True:
    status_response = requests.get(f'http://localhost:8000/scan/status/{scan_id}')
    status = status_response.json()

    print(f"状态: {status['status']}, 进度: {status['progress']}%")

    if status['status'] in ['completed', 'failed']:
        break

    time.sleep(5)

# 获取结果
if status['status'] == 'completed':
    results_response = requests.get(f'http://localhost:8000/scan/results/{scan_id}')
    results = results_response.json()
    print("扫描结果:", results)
```

## 输入输出示例

### 输入文件示例

**URL 列表文件 (urls.txt)**:

```
http://testphp.vulnweb.com/listproducts.php?cat=1
http://testphp.vulnweb.com/artists.php?artist=1
http://testphp.vulnweb.com/search.php?test=query
```

### API 响应示例

#### 成功响应

```json
{
  "scan_info": {
    "scan_id": "scan_1693123456_1234",
    "status": "completed",
    "progress": 100,
    "message": "Scan completed successfully"
  },
  "detailed_results": {
    "final_results": {
      "total_vulnerabilities": 3,
      "vulnerabilities": [
        {
          "url": "http://target.com/search.php?q=test",
          "severity": "HIGH",
          "type": "Reflected",
          "payload": "<script>alert('XSS')</script>",
          "parameter": "q",
          "confidence": 90
        }
      ]
    },
    "optimized_results": {
      "total_unique_vulnerabilities": 3,
      "deduplication_rate": "23.1%"
    }
  }
}
```

#### 扫描状态响应

```json
{
  "scan_id": "scan_1693123456_1234",
  "target_url": "http://target.com",
  "status": "running",
  "progress": 65,
  "message": "Running Dalfox URL scan...",
  "created_at": "2023-XX-XXTXX:XX:XX"
}
```

#### 错误响应

```json
{
  "success": false,
  "message": "Invalid URL format. Must start with http:// or https://",
  "error": "Validation error"
}
```

### 响应字段说明

| 字段名       | 类型    | 说明                                        |
| ------------ | ------- | ------------------------------------------- |
| `scan_id`    | string  | 扫描任务唯一标识符                          |
| `status`     | string  | 扫描状态 (started/running/completed/failed) |
| `progress`   | int     | 扫描进度百分比 (0-100)                      |
| `message`    | string  | 当前状态描述信息                            |
| `target_url` | string  | 目标 URL                                    |
| `success`    | boolean | 操作是否成功                                |

## 扫描流程

工具按以下三个阶段执行：

### 阶段 1：XSStrike URL 扫描

- 对目标 URL 进行基础扫描
- 生成注入点文件
- 发现潜在漏洞

### 阶段 2：Dalfox URL 扫描

- 使用爬虫发现更多页面
- 执行深度扫描
- 验证漏洞有效性

### 阶段 3：组合扫描

- 基于 XSStrike 结果进行 Dalfox 文件扫描
- 交叉验证漏洞
- 生成最终报告

## 输出结果

每次扫描会在`scan_results/扫描名称/`目录下生成以下文件：

### 主要结果文件

- `final_xss_results.json` - 最终漏洞结果（JSON 格式）
- `scan_summary.txt` - 扫描总结报告
- `optimized_xss_results.json` - 优化后的结果
- `injection_points_simple.txt` - 简化的注入点列表

### 分阶段结果

```
1_xsstrike_url_scan/
├── injectable_urls.txt          # XSStrike发现的注入点
└── vulnerable_findings.json     # XSStrike发现的漏洞

2_dalfox_url_scan/
├── crawled_urls.txt            # 爬虫发现的URL
├── dalfox_url_report.json      # Dalfox URL扫描报告
└── scan_strategy.txt           # 扫描策略信息

3_dalfox_file_scan/
├── dalfox_file_report.json     # Dalfox文件扫描报告
└── dalfox_file_report.txt      # 文本格式报告
```

## 故障排除

### 常见错误及解决方案

#### 1. Dalfox 权限问题

**错误信息**:

```
Permission denied: dalfox/dalfox
```

**解决方案**:

```bash
chmod +x dalfox/dalfox
```

#### 2. Python 依赖问题

**错误信息**:

```
ModuleNotFoundError: No module named 'fastapi'
```

**解决方案**:

```bash
pip install -r requirements_docker.txt
```

#### 3. Docker 构建问题

**错误信息**:

```
unable to prepare context: unable to evaluate symlinks
```

**解决方案**:

- 确保在项目根目录执行 docker 命令
- 检查 .dockerignore 文件配置

#### 4. API 服务启动问题

**错误信息**:

```
Address already in use: 8000
```

**解决方案**:

```bash
# 查找占用进程
lsof -i :8000

# 或使用不同端口
docker run -p 8080:8000 xsscaner-api
```

#### 5. 扫描超时问题

**解决方案**:

- 增加 timeout 参数值
- 减少 threads 数量
- 降低 crawl level

## 常见问题

### Q: 支持哪些类型的 XSS 检测？

A: 工具支持检测：

- 反射型 XSS (Reflected XSS)
- 存储型 XSS (Stored XSS)
- DOM 型 XSS (DOM-based XSS)
- 基于各种编码和过滤绕过的 XSS

### Q: API 扫描结果保存多长时间？

A:

- 内存中的扫描状态：服务重启后清空
- 文件系统中的详细结果：永久保存在 scan_results 目录
- 建议定期清理旧的扫描结果以节省磁盘空间

### Q: 如何提高扫描准确率？

A:

1. 启用爬虫模式 (`crawl: true`)
2. 适当增加爬虫深度 (`level: 2-3`)
3. 使用合适的线程数 (`threads: 3-5`)
4. 检查网络连接稳定性
5. 确保目标网站可正常访问

### Q: Docker 容器如何持久化扫描结果？

A: 使用 volume 挂载：

```bash
docker run -v $(pwd)/scan_results:/app/scan_results xsscaner-api
```

或使用 docker-compose（已配置）：

```bash
docker-compose up -d
```

### Q: 可以同时运行多个扫描任务吗？

A:

- API 模式：支持多个异步扫描任务
- CLI 模式：需要分别运行多个进程实例
- Docker：可以启动多个容器实例

### Q: 如何自定义扫描参数？

A:

- CLI：使用命令行参数
- API：在请求 body 中指定参数
- 高级配置：修改 dalfox_config.json

## 性能优化

### 扫描性能调优

1. **线程数量调整**

   - 网络较好：threads = 5-10
   - 网络一般：threads = 3-5
   - 网络较差：threads = 1-3

2. **爬虫深度控制**

   - 小型站点：level = 2-3
   - 中型站点：level = 1-2
   - 大型站点：level = 1

3. **超时时间设置**
   - 快速扫描：timeout = 10-20s
   - 标准扫描：timeout = 30-60s
   - 深度扫描：timeout = 60-120s

### Docker 性能优化

```bash
# 限制容器资源使用
docker run --memory=2g --cpus=2 -p 8000:8000 xsscaner-api

# 使用 SSD 存储卷
docker run -v /fast-storage/scan_results:/app/scan_results xsscaner-api
```

## 安全注意事项

1. **授权确认**: 确保对目标站点有合法测试授权
2. **网络隔离**: 在隔离的测试网络环境中使用
3. **数据保护**: 扫描结果可能包含敏感信息，注意保护
4. **访问控制**: 生产环境部署时启用身份认证
5. **率限控制**: 避免对目标站点造成过大压力

## 技术架构

### 核心组件

1. **XSStrike**: Python XSS 扫描引擎
2. **Dalfox**: Go 语言 XSS 扫描工具
3. **FastAPI**: Python Web 框架，提供 API 服务
4. **Uvicorn**: ASGI 服务器
5. **Docker**: 容器化部署平台

### 工作流程

1. **URL 解析**: 解析目标 URL 和参数
2. **爬虫发现**: 自动发现更多测试页面
3. **漏洞检测**: 多工具并行扫描
4. **结果合并**: 去重和优化扫描结果
5. **报告生成**: 生成多格式扫描报告

## 免责声明

本工具仅供授权的安全测试使用。使用者需确保：

- 已获得目标系统的合法测试授权
- 遵守相关法律法规和道德规范
- 承担使用工具的风险和责任

未经授权的扫描测试可能违反法律法规，开发者不承担任何法律责任。

## 技术支持

如遇到技术问题，请检查以下项目：

1. Python 版本和依赖包安装
2. Docker 环境配置
3. 网络连接状况
4. 目标站点访问权限
5. 工具文件完整性
