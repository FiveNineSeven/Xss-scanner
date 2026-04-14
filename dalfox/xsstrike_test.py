import json
import logging
import re
import html
from urllib.parse import urlparse, parse_qs, unquote, quote # quote is added for constructing URLs
import time

import requests # 保留用于无法使用 Selenium 或作为后备的情况
import pandas as pd
from selenium import webdriver
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, UnexpectedAlertPresentException, NoAlertPresentException, WebDriverException
from webdriver_manager.chrome import ChromeDriverManager

# --- 日志配置 (Logging Configuration) ---
# 优先配置 webdriver_manager 的日志级别
logging.getLogger('WDM').setLevel(logging.WARNING)

logger = logging.getLogger("xsstrike_selenium_checker") # 使用新的 logger 名称
logger.setLevel(logging.INFO)

if logger.hasHandlers():
    logger.handlers.clear()

fh = logging.FileHandler("xsstrike_selenium_checker.log", mode="w", encoding="utf-8")
fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s - %(message)s"))
logger.addHandler(fh)

ch = logging.StreamHandler()
ch.setFormatter(logging.Formatter("%(levelname)s - %(message)s"))
logger.addHandler(ch)

# --- Selenium WebDriver 初始化 ---
WEBDRIVER_SERVICE = None
try:
    logger.info("正在初始化 Selenium WebDriver (Chrome)...")
    options = webdriver.ChromeOptions()
    # options.add_argument('--headless') # 根据需要取消注释以启用无头模式
    options.add_argument('--disable-gpu')
    options.add_argument('--no-sandbox')
    options.add_argument('--disable-dev-shm-usage')
    options.add_argument("user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
    options.add_experimental_option('excludeSwitches', ['enable-logging'])
    options.add_argument('--log-level=3')
    options.page_load_strategy = 'eager'

    WEBDRIVER_SERVICE = ChromeService(ChromeDriverManager().install())
    logger.info("Selenium WebDriver 初始化成功。")
except Exception as e:
    logger.error(f"Selenium WebDriver 初始化失败: {e}")
    logger.error("请确保已安装 Chrome 浏览器并且 ChromeDriver 与之兼容。")
    logger.error("脚本将无法执行基于浏览器的弹窗检测。")

# --- 1. 载入 vulnerable_findings.json 报告 (Load Report) ---
try:
    # vulnerable_findings.json 通常包含由 XSStrike 或类似工具发现的潜在漏洞列表。
    # 每个条目通常包括 URL (基础URL)、参数 (parameter)、payload 和其他信息。
    with open("./dalfox/vulnerable_findings.json", "r", encoding="utf-8") as f: # 假设文件在当前目录
        findings = json.load(f)
except FileNotFoundError:
    logger.error("错误: vulnerable_findings.json 未找到。请确保文件位于当前目录下。")
    exit()
except json.JSONDecodeError:
    logger.error("错误: 无法解码 vulnerable_findings.json。请确保文件是有效的 JSON 格式。")
    exit()

rows = []
total_findings = len(findings)

# 初始化计数器 (Initialize counters)
vulnerable_count = 0
invalid_payload_count = 0
no_reflection_or_alert_count = 0
request_error_count = 0
missing_data_count = 0
# selenium_error_count = 0 # 如果需要单独统计

logger.info(f"开始对 {total_findings} 个发现进行漏洞验证 (包含弹窗检测)...")

driver = None # 在循环外部声明 driver 变量
if WEBDRIVER_SERVICE: # 仅当 WebDriver 服务初始化成功时才创建 driver 实例
    try:
        driver = webdriver.Chrome(service=WEBDRIVER_SERVICE, options=options)
        driver.set_page_load_timeout(20) # 页面加载超时20秒
        driver.set_script_timeout(10)    # 异步脚本超时10秒
    except Exception as e:
        logger.error(f"创建 WebDriver 实例失败: {e}. 弹窗检测将不可用。")
        driver = None

for index, it in enumerate(findings):
    url_base_from_report = it.get("url")
    param_from_report = it.get("parameter")
    # raw_payload 来自 vulnerable_findings.json，通常是 URL 编码的
    raw_payload_from_report = it.get("payload", "")
    # vulnerable_findings.json 中可能没有 method 字段，默认为 GET
    method = it.get("method", "GET").upper()

    current_status = ""
    current_detail = ""
    decoded_payload_for_report = "N/A"
    # 用于 Selenium 导航或 requests 请求的完整 URL
    poc_url_for_test = "N/A"
    # 用于 POST 请求的 post_data
    post_data_for_test = None
    alert_detected_by_selenium = False
    selenium_check_status = "未执行"

    # 1. 检查关键数据是否缺失
    if not url_base_from_report or not param_from_report:
        missing_data_count += 1
        current_status = "检测不出 - 数据缺失"
        current_detail = f"报告中的 'url' (基础URL) 或 'parameter' (参数名) 缺失。"
        logger.warning(f"跳过发现 {index+1}/{total_findings}: {current_detail} - {it}")
        rows.append({
            "基础URL (url)": url_base_from_report or "N/A", "参数名 (parameter)": param_from_report or "N/A",
            "方法": method, "原始Payload (payload)": raw_payload_from_report or "N/A",
            "解码后用于检查的Payload": decoded_payload_for_report,
            "测试URL/Data": poc_url_for_test, "结果": current_status, "详细信息": current_detail,
            "Selenium弹窗检测": selenium_check_status
        })
        continue

    # 2. 检查 Payload 是否无效
    if not raw_payload_from_report:
        invalid_payload_count += 1
        current_status = "Payload 无效"
        current_detail = "报告中的 'payload' 字段为空。"
        logger.warning(f"发现 {index+1}/{total_findings}: {current_detail} - {it}")
        rows.append({
            "基础URL (url)": url_base_from_report, "参数名 (parameter)": param_from_report,
            "方法": method, "原始Payload (payload)": raw_payload_from_report, # 会是空字符串
            "解码后用于检查的Payload": decoded_payload_for_report,
            "测试URL/Data": poc_url_for_test, "结果": current_status, "详细信息": current_detail,
            "Selenium弹窗检测": selenium_check_status
        })
        continue

    # 3. 构造 PoC URL 或 POST 数据
    # raw_payload_from_report 已经是 URL 编码的，可以直接用于构建查询字符串
    # requests 库在发送 GET 请求时，如果 URL 中的参数值已编码，它不会再次编码
    # 对于 POST 请求，requests 会自动对字典数据进行表单 URL 编码，所以 raw_payload_from_report 应该保持原样（通常是已编码的）
    try:
        if method == "GET":
            separator = '&' if '?' in url_base_from_report else '?'
            # quote(raw_payload_from_report, safe='') 确保 payload 中的特殊字符如 & = ? / 被正确处理
            # 但通常 XSStrike 提供的 payload 已经是编码好的，直接拼接可能更符合原始意图
            poc_url_for_test = f"{url_base_from_report}{separator}{param_from_report}={raw_payload_from_report}"
        elif method == "POST":
            poc_url_for_test = url_base_from_report # POST 请求发送到基础 URL
            post_data_for_test = {param_from_report: raw_payload_from_report}
        else: # 其他方法暂不处理
            request_error_count +=1
            current_status = "检测不出 - 方法不支持"
            current_detail = f"不支持的 HTTP 方法: {method}"
            logger.warning(f"发现 {index+1}/{total_findings}: {current_detail} - {it}")
            rows.append({
                "基础URL (url)": url_base_from_report, "参数名 (parameter)": param_from_report,
                "方法": method, "原始Payload (payload)": raw_payload_from_report,
                "解码后用于检查的Payload": decoded_payload_for_report,
                "测试URL/Data": "N/A", "结果": current_status, "详细信息": current_detail,
                "Selenium弹窗检测": selenium_check_status
            })
            continue
    except Exception as e:
        request_error_count +=1
        current_status = "检测不出 - 请求构造错误"
        current_detail = f"构造请求时出错: {str(e)}"
        logger.error(f"[请求构造错误] 发现 {index+1}/{total_findings}: {current_detail} - {it}")
        rows.append({
            "基础URL (url)": url_base_from_report, "参数名 (parameter)": param_from_report,
            "方法": method, "原始Payload (payload)": raw_payload_from_report,
            "解码后用于检查的Payload": decoded_payload_for_report,
            "测试URL/Data": "N/A", "结果": current_status, "详细信息": current_detail,
            "Selenium弹窗检测": selenium_check_status
        })
        continue

    decoded_payload_for_report = unquote(raw_payload_from_report)

    # --- Selenium 弹窗检测 (仅对 GET 请求且 WebDriver 可用时) ---
    if method == "GET" and driver:
        try:
            logger.debug(f"Selenium 尝试访问: {poc_url_for_test}")
            driver.get(poc_url_for_test)
            WebDriverWait(driver, 3).until(EC.alert_is_present())
            alert = driver.switch_to.alert
            alert_text = alert.text
            alert.accept()
            alert_detected_by_selenium = True
            current_status = "有效漏洞"
            current_detail = f"Selenium 检测到弹窗！文本: '{alert_text}'"
            vulnerable_count += 1
            logger.info(f"[有效漏洞-弹窗] 发现 {index+1}/{total_findings}: {poc_url_for_test} -> Selenium 捕获到弹窗。")
            selenium_check_status = f"检测到弹窗 ({alert_text[:30]}...)"
        except TimeoutException:
            logger.debug(f"Selenium 在 {poc_url_for_test} 未检测到弹窗 (超时)。")
            selenium_check_status = "未检测到弹窗 (超时)"
        except NoAlertPresentException:
            logger.debug(f"Selenium 在 {poc_url_for_test} 未检测到弹窗 (NoAlertPresentException)。")
            selenium_check_status = "未检测到弹窗 (NoAlertPresent)"
        except UnexpectedAlertPresentException as e_alert:
            alert_text_unexpected = e_alert.alert_text if hasattr(e_alert, 'alert_text') else "N/A"
            logger.warning(f"Selenium 在加载 {poc_url_for_test} 时遇到意外弹窗: {alert_text_unexpected}")
            try:
                # 尝试处理这个意外弹窗
                alert = driver.switch_to.alert
                alert_text_unexpected = alert.text # 重新获取
                alert.accept()
                alert_detected_by_selenium = True # 既然有弹窗，也算检测到了
                current_status = "有效漏洞"
                current_detail = f"Selenium 检测到意外弹窗！文本: '{alert_text_unexpected}'"
                vulnerable_count += 1
                logger.info(f"[有效漏洞-弹窗] 发现 {index+1}/{total_findings}: {poc_url_for_test} -> Selenium 捕获到意外弹窗。")
                selenium_check_status = f"检测到意外弹窗 ({alert_text_unexpected[:30]}...)"
            except NoAlertPresentException:
                selenium_check_status = "尝试处理意外弹窗失败"
        except WebDriverException as e_wd:
            logger.error(f"Selenium WebDriver 访问 {poc_url_for_test} 时出错: {str(e_wd)}")
            selenium_check_status = f"WebDriver错误 ({str(e_wd)[:50]}...)"
            # 不在此处将 current_status 设为错误，允许后续文本检查
        except Exception as e_sel:
            logger.error(f"Selenium 执行 {poc_url_for_test} 时发生未知错误: {str(e_sel)}")
            selenium_check_status = f"未知Selenium错误 ({str(e_sel)[:50]}...)"

    # --- 如果 Selenium 未检测到漏洞或未使用 Selenium (或方法为 POST)，则执行基于文本的反射检查 ---
    if not alert_detected_by_selenium:
        try:
            headers_req = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8',
                'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8'
            }

            if method == "GET":
                resp = requests.get(poc_url_for_test, timeout=15, headers=headers_req)
            elif method == "POST":
                resp = requests.post(poc_url_for_test, data=post_data_for_test, timeout=15, headers=headers_req)
            # else: # 已在前面处理

            resp.raise_for_status() # 检查 HTTP 错误状态码

            try:
                content = resp.text
            except UnicodeDecodeError:
                content = resp.content.decode('utf-8', errors='replace')

            content_after_html_unescape = html.unescape(content)
            norm_content = re.sub(r"\s+", "", content_after_html_unescape).lower()
            norm_payload_to_check = re.sub(r"\s+", "", decoded_payload_for_report).lower()

            if norm_payload_to_check and norm_payload_to_check in norm_content:
                current_status = "有效漏洞" # 通过文本反射确认
                current_detail = f"文本反射检测: 在响应中找到 Payload `{decoded_payload_for_report}`。"
                vulnerable_count += 1
                logger.info(f"[有效漏洞-文本反射] 发现 {index+1}/{total_findings}: {poc_url_for_test if method=='GET' else url_base_from_report} -> Payload 反射。")
            else:
                current_status = "检测不出 - 无反射或弹窗"
                current_detail = "Selenium 未检测到弹窗 (或未执行)，且文本反射检查也未找到 Payload。"
                no_reflection_or_alert_count += 1
                logger.info(f"[无反射或弹窗] 发现 {index+1}/{total_findings}: {poc_url_for_test if method=='GET' else url_base_from_report} -> 未检测到。")

        except requests.exceptions.RequestException as e_req:
            current_status = "检测不出 - 请求/处理错误"
            current_detail = f"HTTP请求异常 (文本检查时): {str(e_req)}"
            request_error_count += 1
            logger.error(f"[请求错误-文本检查] 发现 {index+1}/{total_findings}: {poc_url_for_test if method=='GET' else url_base_from_report} -> {current_detail}")
        except Exception as e_text:
            # 仅当 current_status 尚未被 Selenium 错误设置时才更新
            if not current_status or current_status == "未执行":
                current_status = "检测不出 - 请求/处理错误"
                current_detail = f"意外错误 (文本检查时): {str(e_text)}"
                request_error_count += 1
            logger.error(f"[处理错误-文本检查] 发现 {index+1}/{total_findings}: {poc_url_for_test if method=='GET' else url_base_from_report} -> {current_detail}")

    rows.append({
        "基础URL (url)": url_base_from_report,
        "参数名 (parameter)": param_from_report,
        "方法": method,
        "原始Payload (payload)": raw_payload_from_report,
        "解码后用于检查的Payload": decoded_payload_for_report,
        "测试URL/Data": poc_url_for_test if method == "GET" else f"URL: {poc_url_for_test}, Data: {post_data_for_test}",
        "结果": current_status,
        "详细信息": current_detail,
        "Selenium弹窗检测": selenium_check_status
    })

if driver:
    try:
        driver.quit()
        logger.info("Selenium WebDriver 已关闭。")
    except Exception as e:
        logger.error(f"关闭 Selenium WebDriver 时出错: {e}")
if WEBDRIVER_SERVICE and WEBDRIVER_SERVICE.process:
    try:
        WEBDRIVER_SERVICE.stop()
        logger.info("ChromeDriver 服务已尝试停止。")
    except Exception as e:
        logger.error(f"停止 ChromeDriver 服务时出错: {e}")

# --- 总结统计 (Summary Statistics) ---
logger.info("=== XSStrike Selenium 验证结果总结 ===")
logger.info(f"总计处理发现: {total_findings}")
logger.info(f"有效漏洞 (弹窗或文本反射): {vulnerable_count} ({(vulnerable_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"Payload 无效: {invalid_payload_count} ({(invalid_payload_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"检测不出 - 无反射或弹窗: {no_reflection_or_alert_count} ({(no_reflection_or_alert_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"检测不出 - 请求/处理错误: {request_error_count} ({(request_error_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"检测不出 - 数据缺失: {missing_data_count} ({(missing_data_count/total_findings if total_findings > 0 else 0):.2%})")

df = pd.DataFrame(rows)
df.columns = [
    "基础URL (url)", "参数名 (parameter)", "方法",
    "原始Payload (payload)", "解码后用于检查的Payload",
    "测试URL/Data", "检测结果", "详细信息",
    "Selenium弹窗检测状态"
]
try:
    df.to_excel("xsstrike_results_selenium_categorized.xlsx", index=False)
    logger.info("✅ XSStrike (含Selenium) 结果已保存到 xsstrike_results_selenium_categorized.xlsx")
except Exception as e:
    logger.error(f"保存 XSStrike (含Selenium) 结果到 Excel 失败: {e}")
