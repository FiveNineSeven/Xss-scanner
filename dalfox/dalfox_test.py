import json
import logging
import re
import html
from urllib.parse import urlparse, parse_qs, unquote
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
logger = logging.getLogger("dalfox_selenium_checker")
logger.setLevel(logging.INFO)

if logger.hasHandlers():
    logger.handlers.clear()

fh = logging.FileHandler("dalfox_selenium_checker.log", mode="w", encoding="utf-8")
fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s - %(message)s"))
logger.addHandler(fh)

ch = logging.StreamHandler()
ch.setFormatter(logging.Formatter("%(levelname)s - %(message)s"))
logger.addHandler(ch)

# --- Selenium WebDriver 初始化 ---
# 尝试自动设置 ChromeDriver
# 您可以根据需要更改为 Firefox 或其他浏览器
WEBDRIVER_SERVICE = None
try:
    logger.info("正在初始化 Selenium WebDriver (Chrome)...")
    # selenium 4.10+ 推荐的 Service 对象用法
    options = webdriver.ChromeOptions()
    # options.add_argument('--headless')  # 无头模式，不在前台打开浏览器窗口
    options.add_argument('--disable-gpu')
    options.add_argument('--no-sandbox')
    options.add_argument('--disable-dev-shm-usage')
    options.add_argument("user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
    options.add_experimental_option('excludeSwitches', ['enable-logging']) # 禁止Chrome自身的日志输出到控制台

    # 页面加载策略: 'normal' (等待完整加载), 'eager' (DOM准备好即可), 'none' (立即返回)
    # 对于快速检测弹窗，'eager' 或 'normal' 都可以尝试
    options.page_load_strategy = 'eager'


    WEBDRIVER_SERVICE = ChromeService(ChromeDriverManager().install())
    # driver = webdriver.Chrome(service=WEBDRIVER_SERVICE, options=options) # 在循环外部声明 driver 变量
    logger.info("Selenium WebDriver 初始化成功。")
except Exception as e:
    logger.error(f"Selenium WebDriver 初始化失败: {e}")
    logger.error("请确保已安装 Chrome 浏览器并且 ChromeDriver 与之兼容。")
    logger.error("脚本将无法执行基于浏览器的弹窗检测。")
    # 如果希望在 Selenium 失败时完全退出，可以在这里 exit()
    # exit()

# --- 1. 载入 Dalfox 报表 (Load Dalfox Report) ---
try:
    with open("./dalfox/dalfox_report.json", "r", encoding="utf-8") as f:
        items = json.load(f)
except FileNotFoundError:
    logger.error("错误: dalfox_report.json 未找到。")
    exit()
except json.JSONDecodeError:
    logger.error("错误: 无法解码 dalfox_report.json。")
    exit()

original_item_count = len(items)
items = [it for it in items if isinstance(it, dict) and it.get("data")]
filtered_item_count = len(items)
if original_item_count != filtered_item_count:
    logger.info(f"原始报告条目数: {original_item_count}, 过滤后: {filtered_item_count}")

rows = []
total_findings = filtered_item_count

vulnerable_count = 0
invalid_payload_count = 0
no_reflection_or_alert_count = 0 # 合并无反射和无弹窗
request_error_count = 0
missing_data_count = 0
selenium_error_count = 0

logger.info(f"开始对 {total_findings} 个 Dalfox 发现进行漏洞验证 (包含弹窗检测)...")

driver = None # 在循环外部声明 driver 变量
if WEBDRIVER_SERVICE: # 仅当 WebDriver 服务初始化成功时才创建 driver 实例
    try:
        driver = webdriver.Chrome(service=WEBDRIVER_SERVICE, options=options)
         # 设置页面加载超时和脚本执行超时
        driver.set_page_load_timeout(20) # 页面加载超时20秒
        driver.set_script_timeout(10)    # 异步脚本超时10秒
    except Exception as e:
        logger.error(f"创建 WebDriver 实例失败: {e}. 弹窗检测将不可用。")
        driver = None


for index, it in enumerate(items):
    url_from_report = it["data"]
    method = it.get("method", "GET").upper()
    param_from_report = it.get("param", "")
    payload_field_from_report = it.get("payload")

    current_status = ""
    current_detail = ""
    payload_for_verification_raw = None
    decoded_payload_for_report = "N/A"
    test_url_or_data_repr = url_from_report
    alert_detected_by_selenium = False

    if not url_from_report:
        missing_data_count += 1
        current_status = "检测不出 - 数据缺失"
        current_detail = "报告中的 'data' (URL) 字段为空。"
        # ... (append to rows, continue) ...
        rows.append({
            "原始报告URL (data)": url_from_report or "N/A", "方法": method,
            "参数名 (param)": param_from_report or "N/A",
            "报告的Payload字段 (payload)": payload_field_from_report if payload_field_from_report is not None else "N/A",
            "用于检查的原始Payload": "N/A", "解码后用于检查的Payload": decoded_payload_for_report,
            "测试URL/Data": test_url_or_data_repr, "结果": current_status, "详细信息": current_detail,
            "Selenium弹窗检测": "未执行"
        })
        continue

    if payload_field_from_report is not None and payload_field_from_report != "":
        payload_for_verification_raw = payload_field_from_report
    elif param_from_report:
        try:
            parsed_url_data = urlparse(url_from_report)
            query_params_data = parse_qs(parsed_url_data.query, keep_blank_values=True)
            param_values_from_data = query_params_data.get(param_from_report, [])
            if param_values_from_data:
                payload_for_verification_raw = param_values_from_data[0]
        except Exception as e:
            logger.debug(f"从URL提取payload时出错: {e}")

    if payload_for_verification_raw is None or payload_for_verification_raw == "":
        invalid_payload_count += 1
        current_status = "Payload 无效"
        current_detail = f"未能从报告中确定有效的 Payload (param: '{param_from_report}')。"
        # ... (append to rows, continue) ...
        rows.append({
            "原始报告URL (data)": url_from_report, "方法": method,
            "参数名 (param)": param_from_report or "N/A",
            "报告的Payload字段 (payload)": payload_field_from_report if payload_field_from_report is not None else "N/A",
            "用于检查的原始Payload": payload_for_verification_raw if payload_for_verification_raw is not None else "N/A",
            "解码后用于检查的Payload": decoded_payload_for_report,
            "测试URL/Data": test_url_or_data_repr, "结果": current_status, "详细信息": current_detail,
            "Selenium弹窗检测": "未执行"
        })
        continue

    decoded_payload_for_report = unquote(payload_for_verification_raw)
    selenium_check_status = "未执行"

    # --- Selenium 弹窗检测 (仅对 GET 请求且 WebDriver 可用时) ---
    if method == "GET" and driver:
        try:
            logger.debug(f"Selenium 尝试访问: {url_from_report}")
            driver.get(url_from_report)
            # 等待弹窗出现 (最多等待 N 秒)
            WebDriverWait(driver, 3).until(EC.alert_is_present())
            alert = driver.switch_to.alert
            alert_text = alert.text
            alert.accept() # 关闭弹窗
            alert_detected_by_selenium = True
            current_status = "有效漏洞"
            current_detail = f"Selenium 检测到弹窗！文本: '{alert_text}'"
            vulnerable_count += 1
            logger.info(f"[有效漏洞-弹窗] 发现 {index+1}/{total_findings}: {url_from_report} -> Selenium 捕获到弹窗。")
            selenium_check_status = f"检测到弹窗 ({alert_text[:30]}...)"
        except TimeoutException:
            logger.debug(f"Selenium 在 {url_from_report} 未检测到弹窗 (超时)。")
            selenium_check_status = "未检测到弹窗 (超时)"
            # 没有弹窗，继续进行基于文本的反射检查
        except NoAlertPresentException: # 有时页面加载策略或竞争条件可能导致这个
            logger.debug(f"Selenium 在 {url_from_report} 未检测到弹窗 (NoAlertPresentException)。")
            selenium_check_status = "未检测到弹窗 (NoAlertPresent)"
        except UnexpectedAlertPresentException as e: # 如果在 get() 期间就弹窗了
            logger.warning(f"Selenium 在加载 {url_from_report} 时遇到意外弹窗: {e.alert_text}")
            try:
                alert = driver.switch_to.alert
                alert_text = alert.text
                alert.accept()
                alert_detected_by_selenium = True
                current_status = "有效漏洞"
                current_detail = f"Selenium 检测到意外弹窗！文本: '{alert_text}'"
                vulnerable_count += 1
                logger.info(f"[有效漏洞-弹窗] 发现 {index+1}/{total_findings}: {url_from_report} -> Selenium 捕获到意外弹窗。")
                selenium_check_status = f"检测到意外弹窗 ({alert_text[:30]}...)"
            except NoAlertPresentException:
                selenium_check_status = "尝试处理意外弹窗失败"
        except WebDriverException as e:
            logger.error(f"Selenium WebDriver 访问 {url_from_report} 时出错: {str(e)}")
            selenium_check_status = f"WebDriver错误 ({str(e)[:50]}...)"
            # 可以选择在这里增加 selenium_error_count
            # current_status = "检测不出 - Selenium错误" # 标记为特定错误
            # current_detail = f"Selenium WebDriver 错误: {str(e)}"
            # selenium_error_count += 1
            # 这里我们让它继续尝试文本检查
        except Exception as e: # 其他 Selenium 相关错误
            logger.error(f"Selenium 执行 {url_from_report} 时发生未知错误: {str(e)}")
            selenium_check_status = f"未知Selenium错误 ({str(e)[:50]}...)"
            # selenium_error_count += 1
            # current_status = "检测不出 - Selenium错误"
            # current_detail = f"未知 Selenium 错误: {str(e)}"

    # --- 如果 Selenium 未检测到漏洞或未使用 Selenium，则执行基于文本的反射检查 ---
    if not alert_detected_by_selenium:
        try:
            target_url_for_request = url_from_report
            post_body = None
            if method == "POST":
                if not param_from_report:
                    raise Exception(f"POST 请求缺少参数名 ('param')。")
                parsed_url_for_post = urlparse(url_from_report)
                target_url_for_request = parsed_url_for_post._replace(query=None, fragment=None).geturl()
                post_body = {param_from_report: payload_for_verification_raw}
                test_url_or_data_repr = f"URL: {target_url_for_request}, Data: {post_body}"

            headers_req = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8',
                'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8'
            }

            if method == "GET":
                resp = requests.get(target_url_for_request, timeout=15, headers=headers_req)
            else: # POST
                resp = requests.post(target_url_for_request, data=post_body, timeout=15, headers=headers_req)
            
            resp.raise_for_status()
            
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
                logger.info(f"[有效漏洞-文本反射] 发现 {index+1}/{total_findings}: {test_url_or_data_repr} -> Payload 反射。")
            else:
                current_status = "检测不出 - 无反射或弹窗"
                current_detail = "Selenium 未检测到弹窗，且文本反射检查也未找到 Payload。"
                no_reflection_or_alert_count += 1
                logger.info(f"[无反射或弹窗] 发现 {index+1}/{total_findings}: {test_url_or_data_repr} -> 未检测到。")
        
        except requests.exceptions.RequestException as e:
            current_status = "检测不出 - 请求/处理错误"
            current_detail = f"HTTP请求异常 (文本检查时): {str(e)}"
            request_error_count += 1
            logger.error(f"[请求错误-文本检查] 发现 {index+1}/{total_findings}: {test_url_or_data_repr} -> {current_detail}")
        except Exception as e:
            if not current_status : # 避免覆盖 Selenium 错误
                current_status = "检测不出 - 请求/处理错误"
                current_detail = f"意外错误 (文本检查时): {str(e)}"
                request_error_count += 1
            logger.error(f"[处理错误-文本检查] 发现 {index+1}/{total_findings}: {test_url_or_data_repr} -> {current_detail}")

    rows.append({
        "原始报告URL (data)": url_from_report, "方法": method,
        "参数名 (param)": param_from_report or "N/A",
        "报告的Payload字段 (payload)": payload_field_from_report if payload_field_from_report is not None else "N/A",
        "用于检查的原始Payload": payload_for_verification_raw if payload_for_verification_raw is not None else "N/A",
        "解码后用于检查的Payload": decoded_payload_for_report,
        "测试URL/Data": test_url_or_data_repr, "结果": current_status, "详细信息": current_detail,
        "Selenium弹窗检测": selenium_check_status
    })

if driver: # 关闭 WebDriver
    try:
        driver.quit()
        logger.info("Selenium WebDriver 已关闭。")
    except Exception as e:
        logger.error(f"关闭 Selenium WebDriver 时出错: {e}")
if WEBDRIVER_SERVICE and WEBDRIVER_SERVICE.process: # 确保服务进程存在再尝试停止
    try:
        WEBDRIVER_SERVICE.stop()
        logger.info("ChromeDriver 服务已停止。")
    except Exception as e:
        logger.error(f"停止 ChromeDriver 服务时出错: {e}")


# --- 总结统计 (Summary Statistics) ---
logger.info("=== Dalfox Selenium 验证结果总结 ===")
logger.info(f"总计处理 Dalfox 发现: {total_findings}")
logger.info(f"有效漏洞 (弹窗或文本反射): {vulnerable_count} ({(vulnerable_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"Payload 无效: {invalid_payload_count} ({(invalid_payload_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"检测不出 - 无反射或弹窗: {no_reflection_or_alert_count} ({(no_reflection_or_alert_count/total_findings if total_findings > 0 else 0):.2%})")
logger.info(f"检测不出 - HTTP请求/处理错误 (文本检查时): {request_error_count} ({(request_error_count/total_findings if total_findings > 0 else 0):.2%})")
# logger.info(f"检测不出 - Selenium错误: {selenium_error_count} ({(selenium_error_count/total_findings if total_findings > 0 else 0):.2%})") # 如果单独计数
logger.info(f"检测不出 - 数据缺失: {missing_data_count} ({(missing_data_count/total_findings if total_findings > 0 else 0):.2%})")

df = pd.DataFrame(rows)
df.columns = [
    "原始报告URL (data)", "方法", "参数名 (param)",
    "报告的Payload字段 (payload)", "用于检查的原始Payload",
    "解码后用于检查的Payload", "测试URL/Data", "检测结果", "详细信息",
    "Selenium弹窗检测状态"
]
try:
    df.to_excel("dalfox_results_selenium_categorized.xlsx", index=False)
    logger.info("✅ Dalfox (含Selenium) 结果已保存到 dalfox_results_selenium_categorized.xlsx")
except Exception as e:
    logger.error(f"保存 Dalfox (含Selenium) 结果到 Excel 失败: {e}")

