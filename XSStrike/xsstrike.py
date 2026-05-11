from __future__ import print_function

from core.colors import end, red, white, bad, info

# Just a fancy ass banner
print('''%s
\tXSStrike %sv3.1.5
%s''' % (red, white, end))

try:
    import concurrent.futures
    from urllib.parse import urlparse
    try:
        import fuzzywuzzy
    except ImportError:
        import os
        print ('%s fuzzywuzzy isn\'t installed, installing now.' % info)
        ret_code = os.system('pip3 install fuzzywuzzy')
        if(ret_code != 0):
            print('%s fuzzywuzzy installation failed.' % bad)
            quit()
        print ('%s fuzzywuzzy has been installed, restart XSStrike.' % info)
        quit()
except ImportError:  # throws error in python2
    print('%s XSStrike isn\'t compatible with python2.\n Use python > 3.4 to run XSStrike.' % bad)
    quit()

# Let's import whatever we need from standard lib
import sys
import json
import argparse

# ... and configurations core lib
import core.config
import core.log

# Processing command line arguments, where dest var names will be mapped to local vars with the same name
parser = argparse.ArgumentParser()
parser.add_argument('-u', '--url', help='url', dest='target')
parser.add_argument('--data', help='post data', dest='paramData')
parser.add_argument('-e', '--encode', help='encode payloads', dest='encode')
parser.add_argument('--fuzzer', help='fuzzer',
                    dest='fuzz', action='store_true')
parser.add_argument('--update', help='update',
                    dest='update', action='store_true')
parser.add_argument('--timeout', help='timeout',
                    dest='timeout', type=int, default=core.config.timeout)
parser.add_argument('--proxy', help='use prox(y|ies)',
                    dest='proxy', action='store_true')
parser.add_argument('--crawl', help='crawl',
                    dest='recursive', action='store_true')
parser.add_argument('--json', help='treat post data as json',
                    dest='jsonData', action='store_true')
parser.add_argument('--path', help='inject payloads in the path',
                    dest='path', action='store_true')
parser.add_argument(
    '--seeds', help='load crawling seeds from a file', dest='args_seeds')
parser.add_argument(
    '-f', '--file', help='load payloads from a file', dest='args_file')
parser.add_argument('-l', '--level', help='level of crawling',
                    dest='level', type=int, default=2)
parser.add_argument('--headers', help='add headers',
                    dest='add_headers', nargs='?', const=True)
parser.add_argument('-t', '--threads', help='number of threads',
                    dest='threadCount', type=int, default=core.config.threadCount)
parser.add_argument('-d', '--delay', help='delay between requests',
                    dest='delay', type=int, default=core.config.delay)
parser.add_argument('--skip', help='don\'t ask to continue',
                    dest='skip', action='store_true')
parser.add_argument('--skip-dom', help='skip dom checking',
                    dest='skipDOM', action='store_true')
parser.add_argument('--blind', help='inject blind XSS payload while crawling',
                    dest='blindXSS', action='store_true')
parser.add_argument('--console-log-level', help='Console logging level',
                    dest='console_log_level', default=core.log.console_log_level,
                    choices=core.log.log_config.keys())
parser.add_argument('--file-log-level', help='File logging level', dest='file_log_level',
                    choices=core.log.log_config.keys(), default=None)
parser.add_argument('--log-file', help='Name of the file to log', dest='log_file',
                    default=core.log.log_file)
args = parser.parse_args()

# Pull all parameter values of dict from argparse namespace into local variables of name == key
# The following works, but the static checkers are too static ;-) locals().update(vars(args))
target = args.target
path = args.path
jsonData = args.jsonData
paramData = args.paramData
encode = args.encode
fuzz = args.fuzz
update = args.update
timeout = args.timeout
proxy = args.proxy
recursive = args.recursive
args_file = args.args_file
args_seeds = args.args_seeds
level = args.level
add_headers = args.add_headers
threadCount = args.threadCount
delay = args.delay
skip = args.skip
skipDOM = args.skipDOM
blindXSS = args.blindXSS
core.log.console_log_level = args.console_log_level
core.log.file_log_level = args.file_log_level
core.log.log_file = args.log_file

logger = core.log.setup_logger()

core.config.globalVariables = vars(args)

# --- 初始化漏洞存储列表 ---
core.config.globalVariables['vulnerabilities'] = []
# --- ---
# --- 初始化可注入 URL 存储集合 ---
core.config.globalVariables['injectable_urls'] = set()
# --- ---

# Import everything else required from core lib
from core.config import blindPayload
from core.encoders import base64
from core.photon import photon
from core.prompt import prompt
from core.updater import updater
from core.utils import extractHeaders, reader, converter

from modes.bruteforcer import bruteforcer
from modes.crawl import crawl
from modes.scan import scan
from modes.singleFuzz import singleFuzz

if type(args.add_headers) == bool:
    headers = extractHeaders(prompt())
elif type(args.add_headers) == str:
    headers = extractHeaders(args.add_headers)
else:
    from core.config import headers

core.config.globalVariables['headers'] = headers
core.config.globalVariables['checkedScripts'] = set()
core.config.globalVariables['checkedForms'] = {}
core.config.globalVariables['definitions'] = json.loads('\n'.join(reader(sys.path[0] + '/db/definitions.json')))

if path:
    paramData = converter(target, target)
elif jsonData:
    headers['Content-type'] = 'application/json'
    paramData = converter(paramData)

if args_file:
    if args_file == 'default':
        payloadList = core.config.payloads
    else:
        payloadList = list(filter(None, reader(args_file)))

seedList = []
if args_seeds:
    seedList = list(filter(None, reader(args_seeds)))

encoding = base64 if encode and encode == 'base64' else False

if not proxy:
    core.config.proxies = {}

if update:  # if the user has supplied --update argument
    updater()
    quit()  # quitting because files have been changed

if not target and not args_seeds:  # if the user hasn't supplied a url
    logger.no_format('\n' + parser.format_help().lower())
    quit()

try:
    if fuzz:
        singleFuzz(target, paramData, encoding, headers, delay, timeout)
    elif not recursive and not args_seeds:
        if args_file:
            bruteforcer(target, paramData, payloadList, encoding, headers, delay, timeout)
        else:
            scan(target, paramData, encoding, headers, delay, timeout, skipDOM, skip)
    else:
        if target:
            seedList.append(target)
        for target in seedList:
            logger.run('Crawling the target')
            scheme = urlparse(target).scheme
            logger.debug('Target scheme: {}'.format(scheme))
            host = urlparse(target).netloc
            main_url = scheme + '://' + host
            crawlingResult = photon(target, headers, level,
                                    threadCount, delay, timeout, skipDOM)
            forms = crawlingResult[0]
            domURLs = list(crawlingResult[1])
            difference = abs(len(domURLs) - len(forms))
            if len(domURLs) > len(forms):
                for i in range(difference):
                    forms.append(0)
            elif len(forms) > len(domURLs):
                for i in range(difference):
                    domURLs.append(0)
            threadpool = concurrent.futures.ThreadPoolExecutor(max_workers=threadCount)
            futures = (threadpool.submit(crawl, scheme, host, main_url, form,
                                         blindXSS, blindPayload, headers, delay, timeout,   encoding) for form, domURL in zip(forms, domURLs))
            for i, _ in enumerate(concurrent.futures.as_completed(futures)):
                if i + 1 == len(forms) or (i + 1) % threadCount == 0:
                    logger.info('Progress: %i/%i\r' % (i + 1, len(forms)))
            logger.no_format('')

finally: # 确保无论如何都尝试保存结果
    # --- 保存漏洞发现 ---
    logger.info("检查最终漏洞发现...")
    final_vulnerabilities = core.config.globalVariables.get('vulnerabilities', [])
    if final_vulnerabilities:
        logger.good(f"发现 {len(final_vulnerabilities)} 个潜在漏洞条目，正在去重并保存到文件...")

        unique_vulns_set = set()
        unique_vulns_list = []
        # 去重逻辑
        for vuln in final_vulnerabilities:
            # 基于 URL, 参数, Payload 创建唯一标识符
            vuln_identifier = (
                vuln.get('url', ''),
                vuln.get('parameter', ''),
                vuln.get('payload', '')
            )
            # 检查标识符是否已存在
            if vuln_identifier not in unique_vulns_set:
                unique_vulns_set.add(vuln_identifier)
                unique_vulns_list.append(vuln) # 添加 unique 发现

        logger.info(f"去重后剩余 {len(unique_vulns_list)} 个唯一漏洞发现。")

        try:
            with open("vulnerable_findings.json", "w", encoding="utf-8") as f:
                json.dump(unique_vulns_list, f, indent=4, ensure_ascii=False)
            logger.good("漏洞发现已保存至 vulnerable_findings.json")
            # --- 添加保存 TXT 文件的逻辑 ---
            try:
                with open("vulnerable_findings.txt", "w", encoding="utf-8") as f_txt:
                    # 写入标题
                    f_txt.write("潜在漏洞列表 (URL | 参数 | Payload)\n")
                    f_txt.write("=" * 60 + "\n")

                    # 遍历去重后的漏洞列表
                    for vuln in unique_vulns_list:
                        url = vuln.get('url', 'N/A')
                        parameter = vuln.get('parameter', 'N/A')
                        payload = vuln.get('payload', 'N/A')
                        # 拼接成一行写入
                        f_txt.write(f"{url} | {parameter} | {payload}\n")

                logger.good("漏洞发现已拼接并保存至 vulnerable_findings.txt")
            except Exception as e_txt:
                logger.error(f"保存 TXT 格式漏洞发现失败: {e_txt}")
            # --- ---
        except Exception as e:
            logger.error(f"保存漏洞发现失败: {e}")
    else:
        logger.info("未发现需要保存的漏洞信息。")
    # --- ---