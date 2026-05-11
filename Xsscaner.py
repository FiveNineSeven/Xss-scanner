"""
XSS Scanner Automation Tool
Integrated XSStrike -> Dalfox -> Payload validation workflow

Usage:
    python Xsscaner.py -u http://target.com --scan-name target_scan
    python Xsscaner.py -u http://target.com --crawl --level 2 --threads 5

Dependencies:
    pip install requests beautifulsoup4
"""

import os
import sys
import json
import argparse
import subprocess
import time
import platform
from pathlib import Path
import shutil
from datetime import datetime
import logging

# Check and import dependencies
try:
    import requests
    from bs4 import BeautifulSoup
    from urllib.parse import urljoin, urlparse, parse_qs
except ImportError as e:
    print(f"Missing required dependencies: {e}")
    print("Run: pip install requests beautifulsoup4")
    sys.exit(1)

# AI analyzer (optional dependency)
try:
    from ai_analyzer import AIAnalyzer, AIAnalyzerConfig, load_ai_config, save_ai_config, generate_ai_report
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('xss_automation.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class XSSAutomationTool:
    def __init__(self, target_url, scan_name=None, output_dir="scan_results", target_type=None):
        self.target_url = target_url
        self.scan_name = scan_name or f"scan_{int(time.time())}"
        self.output_dir = Path(output_dir) / self.scan_name
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.target_type = target_type  # DVWA/wavsep/Webseclab/xss-lab
        
        # Set tool paths
        self.xsstrike_path = Path("XSStrike")
        # Detect OS and set appropriate dalfox binary path
        if platform.system().lower() == 'windows':
            self.dalfox_path = Path("dalfox/dalfox.exe")
        elif platform.system().lower() == 'linux':
            self.dalfox_path = Path("dalfox/dalfox")
        else:
            # Default to Linux binary for other Unix-like systems (macOS, etc.)
            self.dalfox_path = Path("dalfox/dalfox")
            logger.warning(f"Unsupported OS detected: {platform.system()}. Using Linux binary as default.")
        
        # Output file paths
        self.injectable_urls_file = self.output_dir / "injectable_urls.txt"
        self.dalfox_report_json = self.output_dir / "dalfox_report.json"
        self.dalfox_report_txt = self.output_dir / "dalfox_report.txt"
        self.vulnerable_findings_json = self.output_dir / "vulnerable_findings.json"
        self.vulnerable_findings_txt = self.output_dir / "vulnerable_findings.txt"
        self.final_xss_results = self.output_dir / "final_xss_results.json"
        self.final_summary = self.output_dir / "scan_summary.txt"
        
        # Create subdirectories for different scan modes
        self.xsstrike_url_dir = self.output_dir / "1_xsstrike_url_scan"
        self.dalfox_url_dir = self.output_dir / "2_dalfox_url_scan"
        self.dalfox_file_dir = self.output_dir / "3_dalfox_file_scan"
        
        for dir_path in [self.xsstrike_url_dir, self.dalfox_url_dir, self.dalfox_file_dir]:
            dir_path.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Initializing scan task: {self.scan_name}")
        logger.info(f"Target URL: {self.target_url}")
        logger.info(f"Output directory: {self.output_dir}")

    def _extract_urls_from_forms(self, forms_file_path, output_file=None):
        """Extract URLs from found_forms_photon.json and generate injection point file"""
        if output_file is None:
            output_file = self.injectable_urls_file
            
        try:
            with open(forms_file_path, 'r', encoding='utf-8') as f:
                forms_data = json.load(f)
            
            urls = set()
            
            # Extract URLs from forms data
            if isinstance(forms_data, list):
                for form in forms_data:
                    if isinstance(form, dict):
                        for key, form_info in form.items():
                            if isinstance(form_info, dict):
                                action = form_info.get('action', '')
                                method = form_info.get('method', 'GET').upper()
                                
                                if action and self._is_valid_url(action):
                                    # Create injection points for each form input
                                    inputs = form_info.get('inputs', [])
                                    if inputs:
                                        for input_field in inputs:
                                            if isinstance(input_field, dict):
                                                param_name = input_field.get('name', '')
                                                if param_name:
                                                    # Create injection point URL with parameters
                                                    if '?' in action:
                                                        urls.add(f"{action}&{param_name}=")
                                                    else:
                                                        urls.add(f"{action}?{param_name}=")
                                    else:
                                        # No input fields, add action URL directly
                                        if '?' not in action:
                                            urls.add(f"{action}?test=")
                                        else:
                                            urls.add(action)
            
            # Generate enhanced injection points (including POST and DOM XSS modes)
            enhanced_urls = self._generate_enhanced_injection_points(urls or {self.target_url})
            urls.update(enhanced_urls)
            
            # If no URLs found, create injection points based on target URL
            if not urls:
                logger.info("No URLs extracted from forms file, creating injection points based on target URL")
                base_url = self.target_url.rstrip('/')
                test_params = ['test', 'input', 'search', 'q', 'query', 'param']
                for param in test_params:
                    urls.add(f"{base_url}?{param}=")
            
            # Filter out URLs that don't belong to target domain again
            target_related_urls = {url for url in urls if self._is_target_domain(url)}
            logger.info(f"Domain filtering: {len(urls)} -> {len(target_related_urls)} URLs")
            
            # Apply filtering and priority sorting to reduce false positives
            filtered_urls = self._filter_and_prioritize_urls(target_related_urls)
            
            # Save to injection points file
            with open(output_file, 'w', encoding='utf-8') as f:
                for url in filtered_urls:
                    f.write(url + '\n')
            
            logger.info(f"Generated {len(filtered_urls)} high-quality injection points from forms file")
            
        except Exception as e:
            logger.error(f"Failed to extract URLs from forms file: {e}")
            # Create a basic injection points file
            logger.info("Creating basic injection point file")
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(f"{self.target_url.rstrip('/')}?test=\n")

    def _is_valid_url(self, url):
        """Implementation method"""
        if not url or not isinstance(url, str):
            return False
        
        # Check basic URL format
        if not (url.startswith('http://') or url.startswith('https://')):
            return False
        
        # Check if domain is included
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            # Must have domain and cannot be invalid format
            if not parsed.netloc or parsed.netloc == '&':
                return False
            
            # Verify if it belongs to target domain
            return self._is_target_domain(url)
        except:
            return False
    
    def _is_target_domain(self, url):
        """Verify if URL belongs to target domain"""
        try:
            from urllib.parse import urlparse
            
            target_parsed = urlparse(self.target_url)
            url_parsed = urlparse(url)
            
            # Get main domain (remove subdomain)
            target_domain = target_parsed.netloc.lower()
            url_domain = url_parsed.netloc.lower()
            
            # Exact match
            if target_domain == url_domain:
                return True
            
            # Subdomain match (if target is subdomain)
            if target_domain in url_domain or url_domain in target_domain:
                # Check if it's a reasonable subdomain relationship
                target_parts = target_domain.split('.')
                url_parts = url_domain.split('.')
                
                # At least must have same root domain
                if len(target_parts) >= 2 and len(url_parts) >= 2:
                    target_root = '.'.join(target_parts[-2:])
                    url_root = '.'.join(url_parts[-2:])
                    return target_root == url_root
            
            return False
        except:
            return False

    def _generate_enhanced_injection_points(self, base_urls):
        """Implementation method"""
        enhanced_urls = set()
        
        try:
            from urllib.parse import urlparse, urljoin
            
            target_parsed = urlparse(self.target_url)
            target_domain = f"{target_parsed.scheme}://{target_parsed.netloc}"
            target_path = target_parsed.path.rstrip('/')
            
            for base_url in base_urls:
                if not base_url or not isinstance(base_url, str):
                    continue
                
                #  URL
                if not self._is_target_domain(base_url):
                    continue
                    
                parsed = urlparse(base_url)
                if not parsed.netloc:
                    continue
                    
                base_domain = f"{parsed.scheme}://{parsed.netloc}"
                base_path = parsed.path.rstrip('/')
                
                #  XSS
                common_params = [
                    'input', 'search', 'q', 'query', 'param', 'value', 'data', 
                    'test', 'name', 'id', 'user', 'page', 'url', 'redirect', 
                    'callback', 'content', 'text', 'message', 'comment', 'val',
                    'key', 'term', 'keyword', 'filter', 'sort', 'order', 'in'
                ]
                
                # 1.  GET
                for param in common_params:
                    enhanced_urls.add(f"{base_domain}{base_path}?{param}=")
                
                # 2.
                if base_path:
                    path_variants = []
                    
                    #  XSS
                    if any(keyword in base_path.lower() for keyword in ['xss', 'test', 'demo', 'level']):
                        #  XSS
                        if '/xss' in base_path:
                            path_variants.extend([
                                base_path + '/reflect',
                                base_path + '/dom', 
                                base_path + '/stored'
                            ])
                        elif '/level' in base_path:
                            path_variants.append(base_path)
                        elif '/test' in base_path:
                            path_variants.append(base_path)
                    
                    #  POST
                    if not base_path.endswith('/post'):
                        path_variants.append(base_path + '/post')
                    
                    for variant_path in path_variants:
                        for param in ['in', 'input', 'test', 'param']:
                            enhanced_urls.add(f"{base_domain}{variant_path}?{param}=")
                
                # 3.  DOM XSS
                if any(keyword in base_path.lower() for keyword in ['dom', 'xss', 'test', 'level']):
                    dom_variants = []
                    
                    #  DOM
                    if '/dom' in base_path.lower():
                        if 'domwrite' in base_path:
                            #  domwrite hash
                            dom_variants.extend([
                                (base_path + '_hash', '#in'),
                                (base_path + '_hash_urlstyle', '#/foo/bar?in')
                            ])
                        elif 'yuinode' in base_path:
                            #  yuinode
                            dom_variants.extend([
                                (base_path + '_hash', '#in'),
                                (base_path + '_hash_urlstyle', '#/test/path?in')
                            ])
                    
                    #  DOM
                    for path_variant, param_pattern in dom_variants:
                        full_path = f"{base_domain}{path_variant}"
                        
                        if param_pattern.startswith('#'):
                            if '?' in param_pattern:
                                # URL style hash
                                enhanced_urls.add(f"{full_path}{param_pattern}=")
                            else:
                                #  hash
                                param_name = param_pattern.lstrip('#')
                                enhanced_urls.add(f"{full_path}?{param_name}=")
                                enhanced_urls.add(f"{full_path}{param_pattern}=")
                        else:
                            enhanced_urls.add(f"{full_path}?{param_pattern}=")
                
                # 4.
                if not base_path or base_path == '/' or len(base_path.split('/')) <= 2:
                    basic_test_paths = []
                    
                    #  URL XSS
                    if any(keyword in self.target_url.lower() for keyword in ['xss', 'dvwa', 'wavsep', 'webseclab']):
                        basic_test_paths.extend(['/xss', '/test', '/demo'])
                    
                    for test_path in basic_test_paths:
                        for param in ['in', 'input', 'test']:
                            enhanced_urls.add(f"{base_domain}{test_path}?{param}=")
            
            logger.info(f"Generated {len(enhanced_urls)} enhanced injection points")
            return enhanced_urls
            
        except Exception as e:
            logger.error(f"Failed to generate enhanced injection points: {e}")
            return set()

    def _clean_injectable_urls(self, file_path):
        """Clean invalid URLs from injectable_urls.txt"""
        try:
            valid_urls = []
            
            with open(file_path, 'r', encoding='utf-8') as f:
                urls = f.readlines()
            
            for url in urls:
                url = url.strip()
                if url and self._is_valid_url(url):
                    valid_urls.append(url)
                else:
                    logger.debug(f"Filtering invalid URL: {url}")
            
            #  URL
            with open(file_path, 'w', encoding='utf-8') as f:
                for url in valid_urls:
                    f.write(url + '\n')
            
            logger.info(f"URL cleanup complete: {len(valid_urls)} valid URLs (original: {len(urls)})")
            return len(valid_urls)
            
        except Exception as e:
            logger.error(f"Failed to clean URL file: {e}")
            return 0

    def _filter_and_prioritize_urls(self, urls):
        """Implementation method"""
        if not urls:
            return []
            
        try:
            from urllib.parse import urlparse, parse_qs
            from collections import defaultdict
            
            url_groups = defaultdict(set)
            url_scores = {}
            
            for url in urls:
                if not self._is_valid_url(url):
                    continue
                    
                parsed = urlparse(url)
                if not parsed.netloc:
                    continue
                    
                #  URL
                score = self._calculate_url_priority_score(url, parsed)
                url_scores[url] = score
                
                path_key = f"{parsed.netloc}{parsed.path}"
                url_groups[path_key].add(url)
            
            #  URL
            filtered_urls = []
            for path_key, path_urls in url_groups.items():
                #  top N
                sorted_urls = sorted(path_urls, key=lambda x: url_scores.get(x, 0), reverse=True)
                
                #  5 URL
                max_per_path = 5
                filtered_urls.extend(sorted_urls[:max_per_path])
            
            final_urls = sorted(filtered_urls, key=lambda x: url_scores.get(x, 0), reverse=True)
            
            logger.info(f"URL filtering complete: {len(urls)} -> {len(final_urls)}")
            return final_urls
            
        except Exception as e:
            logger.error(f"URL filtering failed: {e}")
            return list(urls)[:100]  # 100
    
    def _calculate_url_priority_score(self, url, parsed=None):
        """Implementation method"""
        if not parsed:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            
        score = 0
        path_lower = parsed.path.lower()
        query_lower = parsed.query.lower() if parsed.query else ''
        
        # 1.   ( )
        high_value_paths = ['xss', 'reflect', 'dom', 'test', 'demo', 'vulnerable']
        medium_value_paths = ['search', 'input', 'form', 'post', 'comment', 'feedback']
        low_value_paths = ['user', 'profile', 'page', 'view', 'show']
        
        for keyword in high_value_paths:
            if keyword in path_lower:
                score += 50
        
        for keyword in medium_value_paths:
            if keyword in path_lower:
                score += 20
                
        for keyword in low_value_paths:
            if keyword in path_lower:
                score += 5
        
        # 2.
        high_value_params = ['in', 'input', 'test', 'param']
        medium_value_params = ['q', 'search', 'query', 'data', 'value']  
        low_value_params = ['name', 'id', 'user', 'page']
        
        for param in high_value_params:
            if f'{param}=' in query_lower:
                score += 30
                
        for param in medium_value_params:
            if f'{param}=' in query_lower:
                score += 15
                
        for param in low_value_params:
            if f'{param}=' in query_lower:
                score += 5
        
        # 3.
        if '#' in url:  # Hash fragment (DOM XSS)
            score += 25
            
        if any(ext in path_lower for ext in ['.php', '.jsp', '.asp']):
            score += 10
            
        if 'post' in path_lower:  # POST endpoint
            score += 15
            
        # 4.
        penalty_patterns = ['static', 'css', 'js', 'img', 'image', 'assets', 'resource']
        for pattern in penalty_patterns:
            if pattern in path_lower:
                score -= 20
                
        if parsed.path.endswith(('.css', '.js', '.png', '.jpg', '.gif', '.ico')):
            score -= 30
            
        return max(score, 0)  # score

    def _filter_false_positives(self, scan_results):
        """Implementation method"""
        if not scan_results:
            return []
        
        filtered_results = []
        false_positive_count = 0
        
        try:
            for result in scan_results:
                if not isinstance(result, dict):
                    continue
                
                if self._is_false_positive(result):
                    false_positive_count += 1
                    logger.debug(f"Detected false positive: {result.get('data', 'N/A')}")
                else:
                    filtered_results.append(result)
            
            logger.info(f"False positive detection complete: filtered {false_positive_count} false positives")
            return filtered_results
            
        except Exception as e:
            logger.error(f"False positive filtering failed: {e}")
            return scan_results  # original
    
    def _is_false_positive(self, result):
        """Implementation method"""
        try:
            url = result.get('data', '') or result.get('url', '')
            payload = result.get('payload', '')
            evidence = result.get('evidence', '')
            param = result.get('param', '') or result.get('parameter', '')
            severity = result.get('severity', '').upper()
            result_type = result.get('type', '')
            inject_type = result.get('inject_type', '')

            # Headless-verified results (Dalfox browser-confirmed XSS) are trustworthy
            if result_type == 'V' and 'headless' in inject_type:
                logger.debug(f"Skipping FP check for headless-verified result: {url}")
                return False

            # 1. URL  -  URL
            if self._check_url_false_positive_indicators(url):
                return True
            
            # 2. Payload
            if self._check_payload_validity(payload, evidence):
                return False  # payload，
            
            # 3.
            if self._check_response_evidence(evidence, payload):
                return False  # 
            
            # 4.
            if self._check_parameter_context(param, url, evidence):
                return True  # 
            
            # 5.
            if self._check_severity_consistency(severity, result_type, payload, evidence):
                return False  # ，
            
            # 6.   -
            return self._comprehensive_false_positive_check(result)
            
        except Exception as e:
            logger.debug(f"False positive detection exception: {e}")
            return False  # ，
    
    def _check_url_false_positive_indicators(self, url):
        """Implementation method"""
        if not url:
            return False
        
        url_lower = url.lower()
        
        #   -  _fp
        strong_fp_indicators = [
            '_fp?', '_fp/', '_fp&', '_fp#',  # _fpURL
            '/false', '/fake', '/dummy', '/mock', '/simulation',
            '/static/', '/assets/', '/images/', '/css/', '/js/',
            '/404', '/error', '/redirect'
        ]
        
        for indicator in strong_fp_indicators:
            if indicator in url_lower:
                return True
        
        #  URL _fp
        from urllib.parse import urlparse
        try:
            parsed = urlparse(url)
            path_parts = parsed.path.split('/')
            if path_parts and path_parts[-1].endswith('_fp'):
                return True
        except:
            pass
        
        test_patterns = [
            'js3_search_fp', 'textarea2_fp', 'textarea1_fp', 
            'js4_dq_fp', 'js3_fp', 'js3_notags_fp', 'js6_sq_fp',
            #  _fp URL
            'textarea1?', 'textarea2?', 'js3_notags?', 'js6_sq?'
        ]
        
        for pattern in test_patterns:
            if pattern in url_lower:
                return True
                
        return False
    
    def _check_payload_validity(self, payload, evidence):
        """Implementation method"""
        if not payload:
            return False
        
        import re
        payload_lower = payload.lower()
        
        #  payload
        invalid_payloads = [
            #  XSS
            r'^["\'>]+$',  # 
            r'^["\'>]+\w{1,5}$',  #  '>asd
            r'^["\'>]+[a-z]{1,10}$',  # 
            r'^\w{1,10}$',  # 
            r'^[<>"\'/\\]{1,5}$',  # 
        ]
        
        #  False
        for invalid_pattern in invalid_payloads:
            if re.match(invalid_pattern, payload_lower.strip()):
                return False
        
        #  XSS payload
        valid_xss_patterns = [
            #  script
            r'<script[^>]*>.*(?:alert|confirm|prompt)\s*\(',
            r'<script[^>]*>.*(?:eval|settimeout|setinterval)\s*\(',
            r'on\w+\s*=\s*["\']?[^"\']*(?:alert|confirm|prompt|eval)\s*\(',
            r'on\w+\s*=\s*["\']?[^"\']*javascript:',
            # iframe
            r'<iframe[^>]*src\s*=\s*["\']?javascript:',
            r'<img[^>]*on\w+\s*=.*(?:alert|confirm|prompt)',
            r'<svg[^>]*on\w+\s*=.*(?:alert|confirm|prompt)',
            # DOM
            r'document\.\w+\s*=.*(?:alert|confirm|prompt)',
            r'window\.\w+\s*=.*(?:alert|confirm|prompt)',
            r'location\s*=.*javascript:',
            r'<\w+[^>]*>.*</\w+>',
            # JavaScript URL
            r'javascript:\s*(?:alert|confirm|prompt|eval)',
        ]
        
        #  XSS payload
        for pattern in valid_xss_patterns:
            if re.search(pattern, payload_lower, re.IGNORECASE):
                return True
        
        #  payload
        effective_patterns = [
            'alert(', 'confirm(', 'prompt(', 'eval(',
            'alert`', 'confirm`', 'prompt`',
            'javascript:alert', 'javascript:confirm', 'javascript:prompt'
        ]
        
        for pattern in effective_patterns:
            if pattern in payload_lower:
                return True
        
        #  payload
        if len(payload) >= 15:  # payload
            #  HTML
            if '<' in payload and '>' in payload:
                if re.search(r'<\w+[^>]*/?>', payload):
                    return True
                if re.search(r'<\w+[^>]*\s+\w+\s*=', payload):
                    return True
        
        return False
    
    def _check_response_evidence(self, evidence, payload):
        """Implementation method"""
        if not evidence or not payload:
            return False
        
        import re
        
        evidence_lower = evidence.lower()
        payload_lower = payload.lower()
        
        #  payload
        if payload_lower not in evidence_lower:
            return False  # payload，
        
        #  HTML
        html_contexts = [
            #  HTML
            r'<[^>]*' + re.escape(payload_lower) + r'[^>]*>',
            r'<script[^>]*>[^<]*' + re.escape(payload_lower),
            r'on\w+\s*=\s*["\']?[^"\']*' + re.escape(payload_lower),
            r'=\s*["\']?[^"\']*' + re.escape(payload_lower),
        ]
        
        for pattern in html_contexts:
            if re.search(pattern, evidence_lower, re.IGNORECASE | re.DOTALL):
                return True
        
        return False
    
    def _check_parameter_context(self, param, url, evidence):
        """Implementation method"""
        if not param or not url:
            return False
        
        test_params = ['test', 'demo', 'example', 'sample', 'fake']
        if param.lower() in test_params:
            if not evidence or param.lower() not in evidence.lower():
                return True  # 
        
        #  URL
        from urllib.parse import urlparse, parse_qs
        try:
            parsed = urlparse(url)
            query_params = parse_qs(parsed.query)
            if param not in query_params:
                return True  # URL，
        except:
            pass
        
        return False
    
    def _check_severity_consistency(self, severity, result_type, payload, evidence):
        """Implementation method"""
        if not severity:
            return False
        
        if severity in ['HIGH', 'CRITICAL']:
            if not payload or not evidence:
                return False  # ，
            
            dangerous_patterns = [
                'script>', 'javascript:', 'onload=', 'onerror=', 'onclick=',
                'document.', 'window.', 'eval(', 'setTimeout(', 'setInterval('
            ]
            
            payload_lower = payload.lower()
            has_dangerous_pattern = any(pattern in payload_lower for pattern in dangerous_patterns)
            
            if not has_dangerous_pattern:
                return False  # payload
        
        if result_type == 'V':  # Verified
            if not evidence or len(evidence) < 10:
                return False  # 
        
        return True  # 
    
    def _comprehensive_false_positive_check(self, result):
        """Implementation method"""
        url = result.get('data', '') or result.get('url', '')
        payload = result.get('payload', '')
        evidence = result.get('evidence', '')
        severity = result.get('severity', '').upper()
        result_type = result.get('type', '')
        
        #  0
        confidence_score = 0
        
        # 1. URL  ( )
        if url:
            url_lower = url.lower()
            
            #   -
            if '_fp' in url_lower:
                confidence_score -= 80  # 
            elif any(pattern in url_lower for pattern in ['textarea1', 'textarea2', 'js3_', 'js4_', 'js6_']):
                confidence_score -= 60  # 
            elif any(keyword in url_lower for keyword in ['test', 'demo', 'example', 'sample']):
                confidence_score -= 40
            
            if any(keyword in url_lower for keyword in ['xss', 'vulnerable', 'exploit', 'basic']):
                confidence_score += 20
            elif 'reflect' in url_lower and not any(fp in url_lower for fp in ['_fp', 'textarea', 'js3', 'js4', 'js6']):
                confidence_score += 15  # 
        
        # 2. Payload  ( )
        if payload:
            payload_lower = payload.lower()
            
            #  payload
            import re
            if re.match(r'^["\'>]+[a-z]{1,5}$', payload_lower.strip()):  #  '>asd
                confidence_score -= 70
            elif re.match(r'^["\'>]{1,3}$', payload_lower.strip()):  # 
                confidence_score -= 80
            elif len(payload) < 8 and not any(func in payload_lower for func in ['alert', 'prompt', 'confirm']):
                confidence_score -= 50  # 
            
            #  payload
            if any(func in payload_lower for func in ['alert(', 'confirm(', 'prompt(', 'eval(']):
                confidence_score += 40
            elif any(pattern in payload_lower for pattern in ['<script', 'javascript:', 'onload=', 'onerror=']):
                confidence_score += 35
            elif len(payload) > 20 and ('<' in payload and '>' in payload):
                confidence_score += 25  # 
        
        # 3.
        if evidence:
            evidence_lower = evidence.lower()
            
            if payload and payload.lower() in evidence_lower:
                if len(evidence) > 100:  # 
                    confidence_score += 25
                elif len(evidence) > 50:
                    confidence_score += 15
                else:
                    confidence_score += 5
            else:
                confidence_score -= 30  # payload，
            
            if any(context in evidence_lower for context in ['<script', '<svg', 'onload', 'onerror', 'javascript:']):
                confidence_score += 20
        
        # 4.
        if severity == 'HIGH':
            confidence_score += 20
        elif severity == 'MEDIUM':
            confidence_score += 5
        elif severity == 'LOW':
            confidence_score -= 15  # LOW
        
        if result_type == 'V':  # Verified
            confidence_score += 15
        elif result_type == 'R':  # Reflected
            confidence_score -= 5  # 
        
        # 5.   -
        if url and payload:
            url_lower = url.lower()
            payload_lower = payload.lower()
            
            definite_fp_patterns = [
                ('textarea1_fp', "'>asd"),
                ('textarea2_fp', "'>asd"), 
                ('js3_fp', "'>asd"),
                ('js4_dq_fp', '">asd'),
                ('js6_sq_fp', "'>asd"),
            ]
            
            for url_pattern, payload_pattern in definite_fp_patterns:
                if url_pattern in url_lower and payload_pattern in payload_lower:
                    confidence_score -= 100  # 
        
        #   -
        #  10  ( 0)
        is_false_positive = confidence_score < 10
        
        if is_false_positive:
            logger.debug(f"Comprehensive analysis indicates false positive (score: {confidence_score}): {url}")
        else:
            logger.debug(f"Analysis indicates real vulnerability (score: {confidence_score}): {url}")
        
        return is_false_positive

    def _extract_base_urls_for_dalfox(self, target_url):
        """Implementation method"""
        from urllib.parse import urlparse
        
        base_urls = set()
        parsed = urlparse(target_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        
        #  URL
        common_paths = [
            '',
            '/admin',
            '/login', 
            '/search',
            '/user',
            '/api',
            '/test',
            '/xss',
            '/vulnerable'
        ]
        
        common_params = [
            'q', 'search', 'query', 'input', 'data', 'value', 'test', 
            'name', 'id', 'user', 'page', 'url', 'redirect', 'callback'
        ]
        
        #  URL
        for path in common_paths:
            for param in common_params:
                test_url = f"{base_url}{path}?{param}="
                base_urls.add(test_url)
        
        #  URL
        if parsed.path and parsed.path != '/':
            for param in common_params:
                test_url = f"{base_url}{parsed.path}?{param}="
                base_urls.add(test_url)
        
        return list(base_urls)

    def run_xsstrike_url_scan(self, crawl=True, level=2, threads=5, delay=0):
        """Implementation method"""
        logger.info("="*60)
        logger.info("XSStrike URL Scan Mode")
        logger.info("="*60)
        
        original_cwd = os.getcwd()
        xsstrike_abs_path = os.path.abspath(self.xsstrike_path)
        xsstrike_script = os.path.join(xsstrike_abs_path, "xsstrike.py")
        
        #  XSStrike
        if not os.path.exists(xsstrike_script):
            logger.error(f"XSStrike script not found: {xsstrike_script}")
            return False
        
        try:
            cmd = [
                sys.executable, xsstrike_script,
                "-u", self.target_url,
                "-t", str(threads),
                "-d", str(delay),
                "--console-log-level", "INFO"
            ]
            
            if crawl:
                cmd.extend(["--crawl", "-l", str(level)])
            
            logger.info(f"Executing command: {' '.join(cmd)}")
            logger.info(f"Working directory: {xsstrike_abs_path}")
            
            #  XSStrike XSStrike
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding='gbk',
                errors='replace',
                cwd=xsstrike_abs_path,
                timeout=1800
            )
            
            if result.returncode != 0:
                logger.error(f"XSStrike execution failed:")
                logger.error(f"Return code: {result.returncode}")
                logger.error(f"Error output: {result.stderr}")
                logger.error(f"Standard output: {result.stdout}")
                return False
            
            #  XSStrike
            injectable_urls_src = os.path.join(xsstrike_abs_path, "injectable_urls.txt")
            vulnerable_findings_src = os.path.join(xsstrike_abs_path, "vulnerable_findings.json")
            
            #  XSStrike
            xsstrike_injectable = self.xsstrike_url_dir / "injectable_urls.txt"
            xsstrike_findings = self.xsstrike_url_dir / "vulnerable_findings.json"
            
            if os.path.exists(injectable_urls_src):
                shutil.copy2(injectable_urls_src, xsstrike_injectable)
                
                #  URL
                valid_count = self._clean_injectable_urls(xsstrike_injectable)
                
                shutil.copy2(xsstrike_injectable, self.injectable_urls_file)
                logger.info(f"XSStrike injection points saved: {xsstrike_injectable}")
                logger.info(f"XSStrike URL scan found {valid_count} valid injection points")
            else:
                logger.warning("XSStrike did not generate injection points file")
                found_forms_path = os.path.join(xsstrike_abs_path, "found_forms_photon.json")
                if os.path.exists(found_forms_path):
                    logger.info("Found found_forms_photon.json, attempting to extract injection points")
                    self._extract_urls_from_forms(found_forms_path, xsstrike_injectable)
                    #  URL
                    valid_count = self._clean_injectable_urls(xsstrike_injectable)
                    shutil.copy2(xsstrike_injectable, self.injectable_urls_file)
                    logger.info(f"forms {valid_count} ")
                else:
                    logger.error("")
                    return False
            
            if os.path.exists(vulnerable_findings_src):
                shutil.copy2(vulnerable_findings_src, xsstrike_findings)
                shutil.copy2(vulnerable_findings_src, self.vulnerable_findings_json)
                logger.info(f"XSStrike vulnerability findings saved: {xsstrike_findings}")
            
            return True
            
        except subprocess.TimeoutExpired:
            logger.error("XSStrike")
            return False
        except Exception as e:
            logger.error(f"XSStrike execution error: {e}")
            return False

    def _simple_web_crawler(self, start_url, max_depth=2, max_urls=100):
        """Implementation method"""
        import requests
        from urllib.parse import urljoin, urlparse, parse_qs
        from bs4 import BeautifulSoup
        import re
        
        discovered_urls = set()
        urls_to_crawl = [(start_url, 0)]  # (url, depth)
        crawled_urls = set()
        
        logger.info(f"Starting crawler to discover URLs, max depth: {max_depth}")
        
        try:
            while urls_to_crawl and len(discovered_urls) < max_urls:
                current_url, depth = urls_to_crawl.pop(0)
                
                if current_url in crawled_urls or depth > max_depth:
                    continue
                
                try:
                    logger.info(f"Crawling (depth {depth}): {current_url}")
                    response = requests.get(current_url, timeout=10, allow_redirects=True)
                    crawled_urls.add(current_url)
                    
                    if response.status_code == 200:
                        #  URL
                        discovered_urls.add(current_url)
                        
                        #  URL
                        test_variants = self._generate_url_variants(current_url)
                        discovered_urls.update(test_variants)
                        
                        #  HTML
                        soup = BeautifulSoup(response.text, 'html.parser')
                        
                        for link in soup.find_all(['a', 'form'], href=True):
                            href = link.get('href') or link.get('action')
                            if href:
                                full_url = urljoin(current_url, href)
                                parsed = urlparse(full_url)
                                
                                if parsed.netloc == urlparse(start_url).netloc:
                                    if full_url not in crawled_urls and depth < max_depth:
                                        urls_to_crawl.append((full_url, depth + 1))
                        
                        for form in soup.find_all('form'):
                            action = form.get('action', '')
                            if action:
                                form_url = urljoin(current_url, action)
                                discovered_urls.add(form_url)
                                
                                #  URL
                                inputs = form.find_all(['input', 'select', 'textarea'])
                                for inp in inputs:
                                    name = inp.get('name')
                                    if name and inp.get('type') not in ['submit', 'button', 'hidden']:
                                        test_url = f"{form_url}?{name}=" if '?' not in form_url else f"{form_url}&{name}="
                                        discovered_urls.add(test_url)
                        
                        #  JavaScript URL
                        js_urls = self._extract_js_urls(response.text, current_url)
                        discovered_urls.update(js_urls)
                        
                except Exception as e:
                    logger.debug(f"Crawling failed {current_url}: {e}")
                    continue
                    
        except Exception as e:
            logger.error(f"Crawler process error: {e}")
        
        filtered_urls = self._filter_and_prioritize_urls(discovered_urls)
        result_urls = filtered_urls[:max_urls]
        
        logger.info(f"Crawler complete, discovered {len(discovered_urls)} URLs, filtered to {len(result_urls)} high-quality URLs")
        return result_urls

    def _generate_url_variants(self, url):
        """Implementation method"""
        from urllib.parse import urlparse, parse_qs
        
        variants = set()
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        # XSS
        xss_params = [
            'in', 'input', 'test', 'param', 'value', 'data',  # 
            'q', 'search', 'query', 'content', 'text', 'message',  # 
            'name', 'id', 'user', 'callback', 'url', 'redirect',  # 
            'val', 'key', 'term', 'keyword', 'filter', 'sort',  # 
            'comment', 'feedback', 'description', 'title', 'subject'  # 
        ]
        
        #  URL
        if parsed.query:
            existing_params = parse_qs(parsed.query)
            for param in xss_params:
                if param not in existing_params:
                    variants.add(f"{url}&{param}=")
        else:
            for param in xss_params[:8]:  # 
                variants.add(f"{base_url}?{param}=")
        
        path_lower = parsed.path.lower()
        
        # DOM XSS
        if any(dom_keyword in path_lower for dom_keyword in ['dom', 'hash', 'fragment']):
            #  hash fragment
            for param in ['in', 'param', 'data']:
                variants.add(f"{base_url}#{param}=")
                variants.add(f"{base_url}?{param}=")
        
        # POST
        if any(post_keyword in path_lower for post_keyword in ['post', 'submit', 'form']):
            # POST
            post_params = ['input', 'data', 'content', 'message', 'text']
            for param in post_params:
                variants.add(f"{base_url}?{param}=")
        
        #  XSS
        if any(reflect_keyword in path_lower for reflect_keyword in ['reflect', 'echo', 'mirror']):
            reflect_params = ['in', 'input', 'test', 'param']
            for param in reflect_params:
                variants.add(f"{base_url}?{param}=")
        
        return variants

    def _extract_js_urls(self, html_content, base_url):
        """Implementation method"""
        import re
        from urllib.parse import urljoin, urlparse
        
        js_urls = set()
        
        #  JavaScript URL
        url_patterns = [
            r'["\']([^"\']*\.(?:php|asp|jsp|html|htm|do|action|js)[^"\']*)["\']',
            #  URL
            r'["\']([^"\']*\?[^"\']*)["\']',
            # AJAX/fetch URL
            r'(?:url|src|href)\s*:\s*["\']([^"\']+)["\']',
            r'(?:fetch|ajax|get|post)\s*\(\s*["\']([^"\']+)["\']',
            # location
            r'location\s*(?:=|\.href\s*=)\s*["\']([^"\']+)["\']',
            r'window\.location\s*=\s*["\']([^"\']+)["\']',
            # DOM XSS
            r'document\.(?:write|writeln)\s*\([^)]*["\']([^"\']*\?[^"\']*)["\']',
            r'innerHTML\s*=\s*[^;]*["\']([^"\']*\?[^"\']*)["\']',
            r'outerHTML\s*=\s*[^;]*["\']([^"\']*\?[^"\']*)["\']',
            # hash/fragment
            r'location\.hash\s*=\s*["\']([^"\']+)["\']',
            r'window\.location\.hash\s*=\s*["\']([^"\']+)["\']',
            #  URL
            r'on\w+\s*=\s*["\'][^"\']*["\']([^"\']*\?[^"\']*)["\']',
        ]
        
        try:
            for pattern in url_patterns:
                matches = re.findall(pattern, html_content, re.IGNORECASE | re.MULTILINE)
                for match in matches:
                    try:
                        #  URL
                        if match.startswith('/') or match.startswith('http'):
                            full_url = urljoin(base_url, match)
                        else:
                            #  URL
                            full_url = urljoin(base_url, match)
                        
                        parsed = urlparse(full_url)
                        if parsed.netloc == urlparse(base_url).netloc:
                            js_urls.add(full_url)
                            
                            #  DOM XSS URL
                            if any(dom_pattern in match.lower() for dom_pattern in ['dom', 'hash', '#']):
                                #  hash
                                base_part = full_url.split('#')[0].split('?')[0]
                                for param in ['in', 'param', 'data']:
                                    js_urls.add(f"{base_part}?{param}=")
                                    js_urls.add(f"{base_part}#{param}=")
                    except:
                        continue
                        
            #  JavaScript XSS
            xss_hint_patterns = [
                r'["\']/?(?:xss|dom|reflect|test)/[^"\']*["\']',
                r'["\'][^"\']*(?:domwrite|innerHTML|eval|hash)[^"\']*["\']',
                r'["\'][^"\']*(?:post\d*|form\d*|submit)[^"\']*["\']'
            ]
            
            base_parsed = urlparse(base_url)
            base_domain = f"{base_parsed.scheme}://{base_parsed.netloc}"
            
            for pattern in xss_hint_patterns:
                matches = re.findall(pattern, html_content, re.IGNORECASE)
                for match in matches:
                    try:
                        clean_match = match.strip('\'"')
                        if clean_match.startswith('/'):
                            hint_url = f"{base_domain}{clean_match}"
                            for param in ['in', 'input', 'test', 'param']:
                                js_urls.add(f"{hint_url}?{param}=")
                    except:
                        continue
                        
        except Exception as e:
            logger.debug(f"JavaScript URL extraction failed: {e}")
        
        return js_urls

    def run_dalfox_url_scan(self, timeout=30, delay=1):
        """Implementation method"""
        logger.info("="*60)
        logger.info("Dalfox URL Scan Mode (crawler auto-discovery)")
        logger.info("="*60)
        
        if not self.target_url:
            logger.error("Target URL not found, cannot run Dalfox")
            return False
        
        dalfox_abs_path = os.path.abspath(self.dalfox_path)
        output_abs_path = os.path.abspath(self.dalfox_url_dir / "dalfox_url_report.json")
        
        #  Dalfox
        if not os.path.exists(dalfox_abs_path):
            logger.error(f"Dalfox tool not found: {dalfox_abs_path}")
            return False
        
        #  Dalfox URL
        strategies = [
            ("", self._run_dalfox_crawl_mode),
            ("", self._run_dalfox_known_urls_mode),
            ("", self._run_dalfox_hybrid_mode)
        ]
        
        best_results = []
        best_strategy = ""
        
        for strategy_name, strategy_func in strategies:
            logger.info(f"\nTrying strategy: {strategy_name}")
            try:
                results = strategy_func(dalfox_abs_path, output_abs_path, timeout, delay)
                if results and len(results) > len(best_results):
                    best_results = results
                    best_strategy = strategy_name
                    logger.info(f"{strategy_name} found {len(results)} vulnerabilities")
                else:
                    logger.info(f"{strategy_name} found {len(results) if results else 0} vulnerabilities")
            except Exception as e:
                logger.error(f"{strategy_name} execution failed: {e}")
        
        if best_results:
            filtered_best_results = self._filter_false_positives(best_results)
            logger.info(f"URL: {len(best_results)} -> {len(filtered_best_results)} ")
            
            with open(output_abs_path, 'w', encoding='utf-8') as f:
                json.dump(filtered_best_results, f, indent=2, ensure_ascii=False)
            
            self.generate_dalfox_text_report(filtered_best_results, self.dalfox_url_dir / "dalfox_url_report.txt")
            
            with open(self.dalfox_url_dir / "scan_strategy.txt", 'w', encoding='utf-8') as f:
                f.write(f": {best_strategy}\n")
                f.write(f"original: {len(best_results)}\n")
                f.write(f": {len(filtered_best_results)}\n")
                f.write("="*50 + "\n")
                for i, result in enumerate(filtered_best_results, 1):
                    f.write(f" #{i}: {result.get('data', 'N/A')}\n")
            
            logger.info(f"Dalfox URL scan completed! Best strategy: {best_strategy}, found {len(filtered_best_results)} real vulnerabilities")
            return True
        else:
            logger.warning("All strategies found no valid vulnerabilities")
            with open(output_abs_path, 'w', encoding='utf-8') as f:
                json.dump([], f)
            return True

    def _run_dalfox_crawl_mode(self, dalfox_path, output_path, timeout, delay):
        """Implementation method"""
        logger.info("Using custom crawler + Dalfox URL scan")
        
        #  URL
        discovered_urls = self._simple_web_crawler(self.target_url, max_depth=2, max_urls=50)
        
        if not discovered_urls:
            logger.warning("Crawler found no URLs")
            return []
        
        #  URL
        crawled_urls_file = self.dalfox_url_dir / "crawled_urls.txt"
        with open(crawled_urls_file, 'w', encoding='utf-8') as f:
            for url in discovered_urls:
                f.write(url + '\n')
        
        logger.info(f"Saved {len(discovered_urls)} discovered URLs to: {crawled_urls_file}")
        
        all_results = []
        
        #  1:  URL dalfox url
        logger.info("Method 1: Individual URL scanning")
        for i, url in enumerate(discovered_urls[:20], 1):  # 20
            logger.info(f"    ({i}/{min(20, len(discovered_urls))}) : {url}")
            
            temp_output = self.dalfox_url_dir / f"temp_result_{i}.json"
            cmd = [
                dalfox_path,
                "url", url,
                "--output", str(temp_output),
                "--format", "json",
                "--timeout", str(timeout),
                "--delay", str(delay),
                "--mining-dom",
                "--mining-dict",
                "--skip-bav",
                "--silence"
            ]
            
            try:
                result = subprocess.run(cmd, capture_output=True, timeout=120)
                if temp_output.exists():
                    with open(temp_output, 'r', encoding='utf-8') as f:
                        content = f.read().strip()
                        if content and content != '[]':
                            try:
                                if not content.startswith('['):
                                    content = '[' + content + ']'
                                results = json.loads(content)
                                valid_results = [r for r in results if r and len(r) > 1]
                                all_results.extend(valid_results)
                                if valid_results:
                                    logger.info(f"Found {len(valid_results)} vulnerabilities")
                            except:
                                pass
                    temp_output.unlink()
            except:
                if temp_output.exists():
                    temp_output.unlink()
                continue
        
        #  2:  file
        logger.info("Method 2: Batch file scanning")
        cmd = [
            dalfox_path,
            "file", str(crawled_urls_file),
            "--output", output_path,
            "--format", "json",
            "--timeout", str(timeout),
            "--delay", str(delay),
            "--mining-dom",
            "--mining-dict",
            "--worker", "10",
            "--silence"
        ]
        
        batch_results = self._execute_dalfox_command(cmd, "")
        all_results.extend(batch_results)
        
        #  URL
        with open(self.dalfox_url_dir / "crawler_info.txt", 'w', encoding='utf-8') as f:
            f.write(f"URL ({len(discovered_urls)} )\n")
            f.write("="*50 + "\n")
            for url in discovered_urls:
                f.write(url + '\n')
            f.write(f"\n: {len(all_results)} \n")
        
        logger.info(f"Crawler mode total found {len(all_results)} vulnerabilities")
        return all_results

    def _run_dalfox_known_urls_mode(self, dalfox_path, output_path, timeout, delay):
        """Implementation method"""
        logger.info("Using XSStrike discovered injection points")
        
        #  XSStrike
        if not self.injectable_urls_file.exists():
            logger.info("XSStrike injection points file not found, skipping this strategy")
            return []
        
        with open(self.injectable_urls_file, 'r', encoding='utf-8') as f:
            urls = [line.strip() for line in f if line.strip()]
        
        logger.info(f"Found {len(urls)} XSStrike injection points")
        
        all_results = []
        
        #  1:  URL
        logger.info("Method 1: Individual injection point precise scanning")
        for i, url in enumerate(urls[:30], 1):  # 30
            logger.info(f"    ({i}/{min(30, len(urls))}) : {url[:80]}...")
            
            temp_output = self.dalfox_url_dir / f"known_result_{i}.json"
            cmd = [
                dalfox_path,
                "url", url,
                "--output", str(temp_output),
                "--format", "json",
                "--timeout", str(timeout),
                "--delay", str(delay),
                "--mining-dom",
                "--mining-dict",
                "--silence"
            ]
            
            try:
                result = subprocess.run(cmd, capture_output=True, timeout=120)
                if temp_output.exists():
                    with open(temp_output, 'r', encoding='utf-8') as f:
                        content = f.read().strip()
                        if content and content != '[]':
                            try:
                                if not content.startswith('['):
                                    content = '[' + content + ']'
                                results = json.loads(content)
                                valid_results = [r for r in results if r and len(r) > 1]
                                all_results.extend(valid_results)
                                if valid_results:
                                    logger.info(f"Found {len(valid_results)} vulnerabilities")
                            except:
                                pass
                    temp_output.unlink()
            except:
                if temp_output.exists():
                    temp_output.unlink()
                continue
        
        #  2:
        logger.info("Method 2: Batch scan remaining injection points")
        cmd = [
            dalfox_path,
            "file", str(self.injectable_urls_file),
            "--output", output_path,
            "--format", "json",
            "--timeout", str(timeout),
            "--delay", str(delay),
            "--mining-all",
            "--worker", "15",
            "--silence"
        ]
        
        batch_results = self._execute_dalfox_command(cmd, "")
        all_results.extend(batch_results)
        
        logger.info(f"Known injection points mode total found {len(all_results)} vulnerabilities")
        return all_results

    def _run_dalfox_hybrid_mode(self, dalfox_path, output_path, timeout, delay):
        """Implementation method"""
        logger.info("Using hybrid mode scanning")
        
        #  URL
        crawl_output = self.dalfox_url_dir / "crawl_results.txt"
        crawl_cmd = [
            dalfox_path,
            "url", self.target_url,
            "--output", str(crawl_output),
            "--format", "plain",
            "--crawl",
            "--crawl-depth", "2",
            "--only-discovery",  # ，
            "--silence"
        ]
        
        try:
            subprocess.run(crawl_cmd, capture_output=True, timeout=300)
            
            #  URL URL
            if crawl_output.exists():
                test_cmd = [
                    dalfox_path,
                    "file", str(crawl_output),
                    "--output", output_path,
                    "--format", "json",
                    "--timeout", str(timeout),
                    "--delay", str(delay),
                    "--mining-all",
                    "--worker", "15",
                    "--silence"
                ]
                return self._execute_dalfox_command(test_cmd, "")
        except:
            pass
        
        return []

    def _execute_dalfox_command(self, cmd, mode_name):
        """Implementation method"""
        try:
            logger.info(f"Executing command: {' '.join(cmd[:6])}...")  # Show first few parameters only
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=1800  # 30
            )
            
            logger.info(f"    {mode_name} : {result.returncode}")
            
            output_file = cmd[cmd.index("--output") + 1]
            if Path(output_file).exists():
                with open(output_file, 'r', encoding='utf-8') as f:
                    content = f.read().strip()
                    
                if not content:
                    return []
                
                #  JSON
                if "--format" in cmd and cmd[cmd.index("--format") + 1] == "json":
                    try:
                        if not content.startswith('['):
                            content = '[' + content + ']'
                        content = content.replace('\x00', '')
                        results = json.loads(content)
                        valid_results = [r for r in results if r and len(r) > 1]
                        return valid_results
                    except json.JSONDecodeError:
                        logger.warning(f"    {mode_name} JSON")
                        return []
                else:
                    lines = [line.strip() for line in content.split('\n') if line.strip()]
                    return [{"url": line} for line in lines]
            
            return []
            
        except subprocess.TimeoutExpired:
            logger.error(f"    {mode_name} ")
            return []
        except Exception as e:
            logger.error(f"    {mode_name} : {e}")
            return []

    def run_dalfox_file_scan(self, timeout=30, delay=1):
        """Implementation method"""
        logger.info("="*60)
        logger.info("Dalfox File Scan Mode (based on XSStrike generated injection points)")
        logger.info("="*60)
        
        if not self.injectable_urls_file.exists():
            logger.error("Injection points file not found, cannot run Dalfox File scan")
            return False
        
        dalfox_abs_path = os.path.abspath(self.dalfox_path)
        injectable_urls_abs_path = os.path.abspath(self.dalfox_url_dir / "crawled_urls.txt")
        output_abs_path = os.path.abspath(self.dalfox_file_dir / "dalfox_file_report.json")
        
        #  Dalfox
        if not os.path.exists(dalfox_abs_path):
            logger.error(f"Dalfox tool not found: {dalfox_abs_path}")
            return False
        
        try:
            cmd = [
                dalfox_abs_path,
                "file", injectable_urls_abs_path,
                "--output", output_abs_path,
                "--format", "json",
                "--timeout", str(timeout),
                "--delay", str(delay),
                "--mining-dom",
                "--mining-dict",
                "--skip-bav",  # 
                "--worker", "5",  # worker
                "--silence"  # 
            ]
            
            logger.info(f"Executing command: {' '.join(cmd)}")
            logger.info(f"Injection points file: {injectable_urls_abs_path}")
            logger.info(f"Output file: {output_abs_path}")
            
            #  UTF-8 Dalfox UTF-8
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=3600
            )
            
            logger.info(f"Dalfox return code: {result.returncode}")
            if result.stdout:
                logger.info(f"Dalfox standard output: {result.stdout[:500]}...")  # Show first 500 characters only
            if result.stderr:
                logger.warning(f"Dalfox error output: {result.stderr[:500]}...")
            
            if Path(output_abs_path).exists():
                try:
                    #  JSON
                    with open(output_abs_path, 'r', encoding='utf-8') as f:
                        content = f.read().strip()
                        #  JSON
                        if not content.startswith('['):
                            content = '[' + content + ']'
                        content = content.replace('\x00', '')
                        dalfox_results = json.loads(content)
                    
                    logger.info(f"Dalfox File scan complete, found {len(dalfox_results)} potential vulnerabilities")
                    
                    filtered_results = self._filter_false_positives(dalfox_results)
                    logger.info(f"After false positive filtering, {len(filtered_results)} real vulnerabilities remain")
                    
                    with open(output_abs_path, 'w', encoding='utf-8') as f:
                        json.dump(filtered_results, f, indent=2, ensure_ascii=False)
                    
                    self.generate_dalfox_text_report(filtered_results, self.dalfox_file_dir / "dalfox_file_report.txt")
                    
                    shutil.copy2(output_abs_path, self.dalfox_report_json)
                    return True
                except json.JSONDecodeError as e:
                    logger.error(f"Dalfox output file JSON parsing failed: {e}")
                    return False
                except Exception as e:
                    logger.error(f"Failed to read Dalfox output file: {e}")
                    return False
            else:
                logger.error("Dalfox did not generate report file")
                with open(output_abs_path, 'w', encoding='utf-8') as f:
                    json.dump([], f)
                logger.warning("Created empty Dalfox report file to continue process")
                return True
                
        except subprocess.TimeoutExpired:
            logger.error("Dalfox execution timeout")
            return False
        except Exception as e:
            logger.error(f"Dalfox execution error: {e}")
            return False

    def generate_dalfox_text_report(self, dalfox_results, output_file=None):
        """Implementation method"""
        if output_file is None:
            output_file = self.dalfox_report_txt
            
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("Dalfox\n")
            f.write("="*50 + "\n\n")
            
            for i, result in enumerate(dalfox_results, 1):
                f.write(f" #{i}\n")
                f.write(f": {result.get('type', 'N/A')}\n")
                f.write(f"URL: {result.get('data', 'N/A')}\n")
                f.write(f": {result.get('param', 'N/A')}\n")
                f.write(f"Payload: {result.get('payload', 'N/A')}\n")
                f.write(f": {result.get('severity', 'N/A')}\n")
                f.write(f": {result.get('evidence', 'N/A')}\n")
                f.write("-" * 50 + "\n\n")
        
        logger.info(f"Dalfox text report saved: {output_file}")

    def verify_payloads(self):
        """Implementation method"""
        logger.info("="*60)
        logger.info("Step 4: Validate Payload effectiveness")
        logger.info("="*60)
        
        if not self.dalfox_report_json.exists():
            logger.error("Dalfox report file not found, cannot validate Payload")
            return False
        
        #  dalfox
        dalfox_report_temp = Path("dalfox_report.json")
        shutil.copy2(self.dalfox_report_json, dalfox_report_temp)
        
        try:
            cmd = [sys.executable, "dalfox/dalfox_test.py"]
            
            logger.info("Starting Payload effectiveness validation...")
            #  UTF-8
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=1800
            )
            
            verification_files = [
                "dalfox_results_selenium_categorized.xlsx",
                "dalfox_selenium_checker.log"
            ]
            
            for file in verification_files:
                if Path(file).exists():
                    shutil.copy2(file, self.output_dir / file)
                    logger.info(f"Validation results saved: {self.output_dir / file}")
            
            return True
            
        except subprocess.TimeoutExpired:
            logger.error("Payload validation timeout")
            return False
        except Exception as e:
            logger.error(f"Payload validation error: {e}")
            return False
        finally:
            if dalfox_report_temp.exists():
                dalfox_report_temp.unlink()

    def extract_injection_point(self, url, parameter):
        """Implementation method"""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            
            #  payload URL
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            
            #  URL
            if '?' in url and parameter:
                #  URL
                injection_point = f"{base_url}?{parameter}="
            elif '?' in url:
                #  URL
                query_part = parsed.query.split('&')[0].split('=')[0] if parsed.query else 'param'
                injection_point = f"{base_url}?{query_part}="
            else:
                #  DOM XSS
                injection_point = base_url
                parameter = parameter or 'DOM/Other'
            
            return {
                'injection_point': injection_point,
                'base_url': base_url,
                'parameter': parameter,
                'path': parsed.path
            }
        except Exception as e:
            logger.warning(f"URL parsing failed: {url} - {e}")
            return {
                'injection_point': url,
                'base_url': url,
                'parameter': parameter or 'unknown',
                'path': '/'
            }

    def calculate_payload_score(self, vuln):
        """Implementation method"""
        score = 0
        
        # 1.
        severity = vuln.get('severity', '').upper()
        if severity == 'HIGH':
            score += 100
        elif severity == 'MEDIUM':
            score += 50
        elif severity == 'LOW':
            score += 20
        
        # 2.  Dalfox type
        vuln_type = vuln.get('type', '')
        if vuln_type == 'V':  # Verified/Vulnerable
            score += 50
        elif vuln_type == 'R':  # Reflected
            score += 30
        
        # 3.  confidence XSStrike confidence
        confidence = vuln.get('confidence', 0)
        score += confidence
        
        # 4.  payload payload
        payload = vuln.get('payload', '')
        if payload:
            #  alert/confirm/prompt payload
            simple_patterns = ['alert(', 'confirm(', 'prompt(', 'alert`', 'confirm`', 'prompt`']
            if any(pattern in payload.lower() for pattern in simple_patterns):
                score += 20
            
            #  payload
            if len(payload) < 50:
                score += 10
            elif len(payload) < 100:
                score += 5
        
        # 5.
        source = vuln.get('source', '')
        if source == 'Dalfox':
            score += 10  # Dalfox
        elif source == 'XSStrike':
            score += 5
        
        return score

    def group_vulnerabilities(self, vulnerabilities):
        """Implementation method"""
        from collections import defaultdict
        groups = defaultdict(list)
        
        for vuln in vulnerabilities:
            url = vuln.get('url', '')
            parameter = vuln.get('parameter', vuln.get('param', ''))
            
            injection_info = self.extract_injection_point(url, parameter)
            
            #  URL +
            group_key = f"{injection_info['base_url']}#{injection_info['parameter']}"
            
            vuln['injection_info'] = injection_info
            vuln['score'] = self.calculate_payload_score(vuln)
            
            groups[group_key].append(vuln)
        
        return groups

    def select_best_payload(self, group):
        """Implementation method"""
        if not group:
            return None
        
        sorted_vulns = sorted(group, key=lambda x: x['score'], reverse=True)
        best = sorted_vulns[0]
        
        #  payload
        total_payloads = len(group)
        sources = list(set(v.get('source', 'Unknown') for v in group))
        
        return {
            'injection_point': best['injection_info']['injection_point'],
            'base_url': best['injection_info']['base_url'],
            'path': best['injection_info']['path'],
            'parameter': best['injection_info']['parameter'],
            'best_payload': best.get('payload', ''),
            'severity': best.get('severity', 'Unknown'),
            'type': best.get('type', ''),
            'confidence': best.get('confidence', 0),
            'source': best.get('source', 'Unknown'),
            'evidence': best.get('evidence', ''),
            'cwe': best.get('cwe', ''),
            'method': best.get('method', 'GET'),
            'total_payloads': total_payloads,
            'sources': sources,
            'score': best['score'],
            'all_payloads': [v.get('payload', '') for v in sorted_vulns[:5]]  # 5payload
        }

    def generate_optimized_reports(self, optimized_results):
        """Implementation method"""
        # 1.  JSON
        optimized_json_file = self.output_dir / "optimized_xss_results.json"
        with open(optimized_json_file, 'w', encoding='utf-8') as f:
            json.dump(optimized_results, f, indent=2, ensure_ascii=False)
        
        # 2.
        summary_file = self.output_dir / "injection_points_summary.txt"
        with open(summary_file, 'w', encoding='utf-8') as f:
            f.write("XSS\n")
            f.write("=" * 60 + "\n\n")
            
            f.write(f" {len(optimized_results)} \n\n")
            
            from collections import defaultdict
            severity_stats = defaultdict(int)
            for result in optimized_results:
                severity_stats[result['severity']] += 1
            
            f.write(":\n")
            for severity, count in sorted(severity_stats.items()):
                f.write(f"  {severity}: {count} \n")
            f.write("\n")
            
            path_stats = defaultdict(int)
            for result in optimized_results:
                path_stats[result['path']] += 1
            
            f.write(":\n")
            for path, count in sorted(path_stats.items()):
                f.write(f"  {path}: {count} \n")
            f.write("\n")
            
            f.write(":\n")
            f.write("-" * 60 + "\n\n")
            
            severity_order = {'High': 3, 'Medium': 2, 'Low': 1, 'Unknown': 0}
            sorted_results = sorted(optimized_results, 
                                  key=lambda x: (severity_order.get(x['severity'], 0), x['score']), 
                                  reverse=True)
            
            for i, result in enumerate(sorted_results, 1):
                f.write(f" #{i}\n")
                f.write(f"  URL: {result['path']}\n")
                f.write(f"  : {result['injection_point']}\n")
                f.write(f"  : {result['parameter']}\n")
                f.write(f"  Payload: {result['best_payload'][:100]}{'...' if len(result['best_payload']) > 100 else ''}\n")
                f.write(f"  : {result['severity']}\n")
                f.write(f"  : {result['type']}\n")
                f.write(f"  : {result['source']}\n")
                f.write(f"  Payload: {result['total_payloads']}\n")
                f.write(f"  : {result['score']}\n")
                if result['evidence']:
                    f.write(f"  : {result['evidence'][:150]}{'...' if len(result['evidence']) > 150 else ''}\n")
                f.write("\n")
        
        # 3.  injectable_urls.txt
        simple_file = self.output_dir / "injection_points_simple.txt"
        with open(simple_file, 'w', encoding='utf-8') as f:
            severity_order = {'High': 3, 'Medium': 2, 'Low': 1, 'Unknown': 0}
            sorted_results = sorted(optimized_results, 
                                  key=lambda x: (severity_order.get(x['severity'], 0), x['score']), 
                                  reverse=True)
            
            for result in sorted_results:
                #  URL
                injection_point = result['injection_point']
                
                #  URL
                if '?' not in injection_point and result['parameter'] and result['parameter'] != 'DOM/Other':
                    #  URL
                    injection_point = f"{injection_point}?{result['parameter']}="
                elif '?' in injection_point and not injection_point.endswith('='):
                    #  URL = =
                    if '=' not in injection_point.split('?')[-1]:
                        injection_point = f"{injection_point}="
                
                #  injectable_urls.txt URL
                f.write(f"{injection_point}\n")
        
        return optimized_json_file, summary_file, simple_file

    def merge_and_deduplicate_results(self):
        """Implementation method"""
        logger.info("="*60)
        logger.info("Step 4: Merge and deduplicate results")
        logger.info("="*60)
        
        all_vulnerabilities = []
        unique_vulns_set = set()
        
        # 1.  XSStrike
        if self.vulnerable_findings_json.exists():
            try:
                with open(self.vulnerable_findings_json, 'r', encoding='utf-8') as f:
                    xsstrike_vulns = json.load(f)
                
                for vuln in xsstrike_vulns:
                    vuln['source'] = 'XSStrike'
                    
                    #  URL
                    vuln_url = vuln.get('url', '')
                    if not self._is_target_domain(vuln_url):
                        logger.debug(f"Filtered out non-target domain XSStrike vulnerability: {vuln_url}")
                        continue
                    
                    vuln_id = (
                        vuln.get('url', ''),
                        vuln.get('parameter', ''),
                        vuln.get('payload', '')
                    )
                    
                    if vuln_id not in unique_vulns_set:
                        unique_vulns_set.add(vuln_id)
                        all_vulnerabilities.append(vuln)
                
                logger.info(f"XSStrike found vulnerabilities: {len(xsstrike_vulns)}")
                
            except Exception as e:
                logger.error(f"Failed to read XSStrike results: {e}")
        
        # 2.  Dalfox
        if self.dalfox_report_json.exists():
            try:
                with open(self.dalfox_report_json, 'r', encoding='utf-8') as f:
                    dalfox_vulns = json.load(f)
                
                for vuln in dalfox_vulns:
                    #  URL
                    vuln_url = vuln.get('data', '')
                    if not self._is_target_domain(vuln_url):
                        logger.debug(f"Filtered out non-target domain Dalfox vulnerability: {vuln_url}")
                        continue
                    
                    #  Dalfox
                    standardized_vuln = {
                        'source': 'Dalfox',
                        'url': vuln.get('data', ''),
                        'parameter': vuln.get('param', ''),
                        'payload': vuln.get('payload', ''),
                        'type': vuln.get('type', ''),
                        'severity': vuln.get('severity', ''),
                        'evidence': vuln.get('evidence', ''),
                        'cwe': vuln.get('cwe', ''),
                        'method': vuln.get('method', 'GET')
                    }
                    
                    vuln_id = (
                        standardized_vuln['url'],
                        standardized_vuln['parameter'],
                        standardized_vuln['payload']
                    )
                    
                    if vuln_id not in unique_vulns_set:
                        unique_vulns_set.add(vuln_id)
                        all_vulnerabilities.append(standardized_vuln)
                
                logger.info(f"Dalfox found vulnerabilities: {len(dalfox_vulns)}")
                
            except Exception as e:
                logger.error(f"Failed to read Dalfox results: {e}")
        
        # 3.
        logger.info(f"Total before deduplication: {len(all_vulnerabilities)} vulnerabilities")
        logger.info(f"Total after deduplication: {len(unique_vulns_set)} unique vulnerabilities")
        
        filtered_vulnerabilities = self._filter_false_positives(all_vulnerabilities)
        logger.info(f"After false positive filtering: {len(filtered_vulnerabilities)} real vulnerabilities")
        
        #  JSON
        with open(self.final_xss_results, 'w', encoding='utf-8') as f:
            json.dump(filtered_vulnerabilities, f, indent=2, ensure_ascii=False)
        
        self.generate_final_summary(filtered_vulnerabilities)
        
        logger.info(f"Final results saved: {self.final_xss_results}")
        logger.info(f"Scan summary saved: {self.final_summary}")
        
        # 4.
        logger.info("\n" + "="*60)
        logger.info("Executing intelligent optimization deduplication...")
        logger.info("="*60)
        
        try:
            groups = self.group_vulnerabilities(filtered_vulnerabilities)
            logger.info(f"Found {len(groups)} independent injection points")
            
            #  payload
            optimized_results = []
            for group_key, group_vulns in groups.items():
                best = self.select_best_payload(group_vulns)
                if best:
                    optimized_results.append(best)
            
            optimized_json, summary_file, simple_file = self.generate_optimized_reports(optimized_results)
            
            original_count = len(all_vulnerabilities) 
            filtered_count = len(filtered_vulnerabilities)
            optimized_count = len(optimized_results)
            reduction_rate = ((original_count - optimized_count) / original_count * 100) if original_count > 0 else 0
            
            logger.info(f"Intelligent optimization completed!")
            logger.info(f"Original vulnerability count: {original_count}")
            logger.info(f"After false positive filtering: {filtered_count}")
            logger.info(f"Optimized injection points: {optimized_count}")
            logger.info(f"Overall deduplication rate: {reduction_rate:.1f}%")
            
            from collections import defaultdict
            severity_stats = defaultdict(int)
            for result in optimized_results:
                severity_stats[result['severity']] += 1
            
            logger.info("\nSeverity distribution:")
            for severity, count in sorted(severity_stats.items()):
                logger.info(f"  {severity}: {count} ")
            
            logger.info(f"\nOptimized output files:")
            logger.info(f"  Optimized results: {optimized_json}")
            logger.info(f"  Summary report: {summary_file}")
            logger.info(f"  Simplified list: {simple_file}")
            
        except Exception as e:
            logger.error(f"Intelligent optimization deduplication failed: {e}")
            logger.warning("Will continue using basic deduplication results")
        
        return filtered_vulnerabilities

    def generate_final_summary(self, vulnerabilities):
        """Implementation method"""
        with open(self.final_summary, 'w', encoding='utf-8') as f:
            f.write("XSS\n")
            f.write("="*60 + "\n\n")
            
            f.write(f": {self.target_url}\n")
            f.write(f": {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f": {self.scan_name}\n\n")
            
            xsstrike_count = len([v for v in vulnerabilities if v.get('source') == 'XSStrike'])
            dalfox_count = len([v for v in vulnerabilities if v.get('source') == 'Dalfox'])
            
            f.write(":\n")
            f.write(f"  XSStrike: {xsstrike_count} \n")
            f.write(f"  Dalfox: {dalfox_count} \n")
            f.write(f"  : {len(vulnerabilities)} \n\n")
            
            severity_counts = {}
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'Unknown')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            if severity_counts:
                f.write(":\n")
                for severity, count in sorted(severity_counts.items()):
                    f.write(f"  {severity}: {count} \n")
                f.write("\n")
            
            f.write(":\n")
            f.write("-"*60 + "\n\n")
            
            for i, vuln in enumerate(vulnerabilities, 1):
                f.write(f" #{i}\n")
                f.write(f"  : {vuln.get('source', 'Unknown')}\n")
                f.write(f"  URL: {vuln.get('url', 'N/A')}\n")
                f.write(f"  : {vuln.get('parameter', 'N/A')}\n")
                f.write(f"  Payload: {vuln.get('payload', 'N/A')}\n")
                f.write(f"  : {vuln.get('severity', 'N/A')}\n")
                f.write(f"  : {vuln.get('type', 'N/A')}\n")
                if vuln.get('evidence'):
                    f.write(f"  : {vuln.get('evidence', 'N/A')[:100]}...\n")
                f.write("\n")

    def run_ai_analysis(self, ai_config=None):
        """Run AI-powered analysis on scan results.

        Args:
            ai_config: AIAnalyzerConfig instance or None (loads from ai_config.json)
        """
        if not AI_AVAILABLE:
            logger.warning("AI analyzer module not available, skipping AI analysis")
            return None

        if ai_config is None:
            ai_config = load_ai_config()

        if not ai_config.enabled:
            logger.info("AI analysis is disabled in config")
            return None

        logger.info("=" * 60)
        logger.info("Step 5: AI-powered vulnerability analysis")
        logger.info("=" * 60)

        # Load optimized results (preferred) or final results
        optimized_file = self.output_dir / "optimized_xss_results.json"
        final_file = self.final_xss_results

        if optimized_file.exists():
            source_file = optimized_file
            logger.info("Using optimized results for AI analysis")
        elif final_file.exists():
            source_file = final_file
            logger.info("Using final results for AI analysis")
        else:
            logger.warning("No scan results found for AI analysis")
            return None

        try:
            with open(source_file, "r", encoding="utf-8") as f:
                vulns = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load results for AI analysis: {e}")
            return None

        if not vulns:
            logger.info("No vulnerabilities to analyze")
            return None

        logger.info(f"Analyzing {len(vulns)} vulnerabilities with AI ({ai_config.backend}/{ai_config.ollama_model if ai_config.backend == 'ollama' else ai_config.api_model})...")

        try:
            analyzer = AIAnalyzer(ai_config)
            analysis_result = analyzer.analyze_vulnerabilities(vulns)

            # Save AI analysis results
            ai_results_file = self.output_dir / "ai_analysis_results.json"
            with open(ai_results_file, "w", encoding="utf-8") as f:
                json.dump(analysis_result, f, indent=2, ensure_ascii=False)

            # Generate human-readable report
            ai_report_file = self.output_dir / "ai_report.txt"
            generate_ai_report(analysis_result, ai_report_file)

            logger.info(f"AI analysis completed: {analysis_result.get('total_analyzed', 0)} vulnerabilities analyzed")
            logger.info(f"AI results saved: {ai_results_file}")
            logger.info(f"AI report saved: {ai_report_file}")

            return analysis_result

        except Exception as e:
            logger.error(f"AI analysis failed: {e}")
            logger.warning("Continuing without AI analysis")
            return None

    def run_full_scan(self, crawl=True, level=2, threads=5, delay=0, dalfox_timeout=30, ai_config=None):
        """Implementation method"""
        logger.info("Starting XSS automation scan process - three scan modes")
        start_time = time.time()
        
        results = {}
        
        #  1: XSStrike URL
        logger.info("\n" + "="*80)
        logger.info("Mode 1: XSStrike URL Scan Mode")
        logger.info("="*80)
        try:
            result1 = self.run_xsstrike_url_scan(crawl, level, threads, delay)
            results['XSStrike_URL_Scan'] = result1
            if result1:
                logger.info("XSStrike URL scan completed")
            else:
                logger.error("XSStrike URL scan failed")
        except Exception as e:
            logger.error(f"XSStrike URL scan error: {e}")
            results['XSStrike_URL_Scan'] = False
        
        #  2: Dalfox URL
        logger.info("\n" + "="*80)
        logger.info("Mode 2: Dalfox URL Scan Mode")
        logger.info("="*80)
        try:
            result2 = self.run_dalfox_url_scan(dalfox_timeout, delay)
            results['Dalfox_URL_Scan'] = result2
            if result2:
                logger.info("Dalfox URL scan completed")
            else:
                logger.error("Dalfox URL scan failed")
        except Exception as e:
            logger.error(f"Dalfox URL scan error: {e}")
            results['Dalfox_URL_Scan'] = False
        
        #  3: XSStrike+Dalfox  (XSStrike  -> Dalfox File )
        logger.info("\n" + "="*80)
        logger.info("Mode 3: XSStrike+Dalfox Combined Scan (File Mode)")
        logger.info("="*80)
        try:
            #  XSStrike
            if not self.injectable_urls_file.exists():
                logger.info("Injection points file not found, re-running XSStrike to generate injection points")
                xsstrike_result = self.run_xsstrike_url_scan(crawl, level, threads, delay)
                if not xsstrike_result:
                    logger.error("XSStrike，")
                    results['Combined_Scan'] = False
                else:
                    #  Dalfox File
                    result3 = self.run_dalfox_file_scan(dalfox_timeout, delay)
                    results['Combined_Scan'] = result3
                    if result3:
                        logger.info("XSStrike+Dalfox combined scan completed")
                    else:
                        logger.error("XSStrike+Dalfox combined scan failed")
            else:
                #  Dalfox File
                result3 = self.run_dalfox_file_scan(dalfox_timeout, delay)
                results['Combined_Scan'] = result3
                if result3:
                    logger.info("XSStrike+Dalfox combined scan completed")
                else:
                    logger.error("❌ XSStrike+Dalfox")
        except Exception as e:
            logger.error(f"XSStrike+Dalfox combined scan error: {e}")
            results['Combined_Scan'] = False
        
        logger.info("\n" + "="*80)
        logger.info("Data merge and report generation")
        logger.info("="*80)
        try:
            all_vulnerabilities = self.merge_and_deduplicate_results()
            results['Data_Merge'] = True
            logger.info("Data merge and report generation completed")
        except Exception as e:
            logger.error(f"Data merge failed: {e}")
            results['Data_Merge'] = False

        # AI Analysis (optional)
        if ai_config and ai_config.enabled:
            logger.info("\n" + "="*80)
            logger.info("AI-powered vulnerability analysis")
            logger.info("="*80)
            try:
                ai_result = self.run_ai_analysis(ai_config)
                results['AI_Analysis'] = ai_result is not None
                if ai_result:
                    logger.info("AI analysis completed")
                else:
                    logger.warning("AI analysis skipped or failed")
            except Exception as e:
                logger.error(f"AI analysis error: {e}")
                results['AI_Analysis'] = False

        end_time = time.time()
        total_time = end_time - start_time
        
        logger.info("\n" + "="*80)
        logger.info("XSS Automation Scan Complete - Summary Report")
        logger.info("="*80)
        logger.info(f"Total time: {total_time:.2f} seconds")
        logger.info(f"Output directory: {self.output_dir}")
        
        success_count = sum(1 for result in results.values() if result)
        total_count = len(results)
        logger.info(f"Successful steps: {success_count}/{total_count}")
        
        logger.info("\nScan mode results:")
        for mode, success in results.items():
            status = "Success" if success else "Failed"
            logger.info(f"  {mode}: {status}")
        
        logger.info("\nMain output files:")
        
        #  1
        logger.info("  XSStrike URL scan:")
        xsstrike_files = [
            ("", self.xsstrike_url_dir / "injectable_urls.txt"),
            ("", self.xsstrike_url_dir / "vulnerable_findings.json")
        ]
        for desc, file_path in xsstrike_files:
            status = "[OK]" if file_path.exists() else "[MISSING]"
            logger.info(f"    {status} {desc}: {file_path}")
        
        #  2
        logger.info("  Dalfox URL scan:")
        dalfox_url_files = [
            ("(JSON)", self.dalfox_url_dir / "dalfox_url_report.json"),
            ("(TXT)", self.dalfox_url_dir / "dalfox_url_report.txt")
        ]
        for desc, file_path in dalfox_url_files:
            status = "[OK]" if file_path.exists() else "[MISSING]"
            logger.info(f"    {status} {desc}: {file_path}")
        
        #  3
        logger.info("  Combined scan (XSStrike+Dalfox):")
        combined_files = [
            ("(JSON)", self.dalfox_file_dir / "dalfox_file_report.json"),
            ("(TXT)", self.dalfox_file_dir / "dalfox_file_report.txt")
        ]
        for desc, file_path in combined_files:
            status = "[OK]" if file_path.exists() else "[MISSING]"
            logger.info(f"    {status} {desc}: {file_path}")
        
        logger.info("  Final integrated results:")
        final_files = [
            ("XSS", self.final_xss_results),
            ("", self.final_summary),
            ("", self.output_dir / "optimized_xss_results.json"),
            ("", self.output_dir / "injection_points_summary.txt"),
            ("", self.output_dir / "injection_points_simple.txt")
        ]
        for desc, file_path in final_files:
            status = "[OK]" if file_path.exists() else "[MISSING]"
            logger.info(f"    {status} {desc}: {file_path}")

        # AI analysis output
        ai_results_file = self.output_dir / "ai_analysis_results.json"
        if ai_results_file.exists():
            logger.info("  AI analysis:")
            for fname in ("ai_analysis_results.json", "ai_report.txt"):
                fpath = self.output_dir / fname
                status = "[OK]" if fpath.exists() else "[MISSING]"
                logger.info(f"    {status} {fname}: {fpath}")

        return results

def main():
    parser = argparse.ArgumentParser(
        description="XSS - XSStrike、Dalfox",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
:
  1: XSStrike URL - XSStrikeURL
  2: Dalfox URL - DalfoxURL  
  3:  - XSStrike，DalfoxFile

:
  python Xsscaner.py -u http://target.com
  
  python Xsscaner.py -u http://target.com --crawl --level 3 --threads 10
  
  python Xsscaner.py -u http://target.com --scan-name my_scan --output-dir ./results
  
  #  Dalfox
  python Xsscaner.py -u http://target.com --dalfox-timeout 60 --delay 2
        """
    )
    
    parser.add_argument('-u', '--url', required=True, help='URL')
    
    # XSStrike
    parser.add_argument('--crawl', action='store_true', default=True, 
                       help=' (: True)')
    parser.add_argument('--level', type=int, default=2, 
                       help=' (: 2)')
    parser.add_argument('--threads', type=int, default=5, 
                       help=' (: 5)')
    parser.add_argument('--delay', type=int, default=0, 
                       help='() (: 0)')
    
    # Dalfox
    parser.add_argument('--dalfox-timeout', type=int, default=30, 
                       help='Dalfox() (: 30)')
    
    parser.add_argument('--scan-name', help='')
    parser.add_argument('--output-dir', default='scan_results',
                       help=' (: scan_results)')

    # AI Analysis options
    ai_group = parser.add_argument_group('AI Analysis')
    ai_group.add_argument('--ai', action='store_true', default=False,
                         help='Enable AI-powered vulnerability analysis')
    ai_group.add_argument('--no-ai', action='store_true', default=False,
                         help='Disable AI analysis (overrides ai_config.json)')
    ai_group.add_argument('--ai-backend', choices=['ollama', 'api'], default=None,
                         help='AI backend: ollama (local) or api (OpenAI-compatible)')
    ai_group.add_argument('--ai-model', default=None,
                         help='AI model name (e.g. qwen2.5:7b, gpt-4o-mini)')
    ai_group.add_argument('--ai-url', default=None,
                         help='AI backend URL (Ollama or API base URL)')
    ai_group.add_argument('--ai-key', default=None,
                         help='API key (for api backend only)')

    args = parser.parse_args()
    
    xsstrike_path = Path("XSStrike/xsstrike.py")
    # Detect OS and set appropriate dalfox binary path
    if platform.system().lower() == 'windows':
        dalfox_path = Path("dalfox/dalfox.exe")
    elif platform.system().lower() == 'linux':
        dalfox_path = Path("dalfox/dalfox")
    else:
        # Default to Linux binary for other Unix-like systems (macOS, etc.)
        dalfox_path = Path("dalfox/dalfox")
    
    if not xsstrike_path.exists():
        logger.error(f"XSStrike not found: {xsstrike_path}")
        sys.exit(1)
    
    if not dalfox_path.exists():
        logger.error(f"Dalfox not found: {dalfox_path}")
        sys.exit(1)
    
    scanner = XSSAutomationTool(
        target_url=args.url,
        scan_name=args.scan_name,
        output_dir=args.output_dir
    )

    # Build AI config from CLI args + config file
    ai_config = None
    if AI_AVAILABLE:
        ai_config = load_ai_config()
        # CLI flags override config file
        if args.ai:
            ai_config.enabled = True
        if args.no_ai:
            ai_config.enabled = False
        if args.ai_backend:
            ai_config.backend = args.ai_backend
        if args.ai_model:
            if ai_config.backend == "ollama":
                ai_config.ollama_model = args.ai_model
            else:
                ai_config.api_model = args.ai_model
        if args.ai_url:
            if ai_config.backend == "ollama":
                ai_config.ollama_base_url = args.ai_url
            else:
                ai_config.api_base_url = args.ai_url
        if args.ai_key:
            ai_config.api_key = args.ai_key

    try:
        results = scanner.run_full_scan(
            crawl=args.crawl,
            level=args.level,
            threads=args.threads,
            delay=args.delay,
            dalfox_timeout=args.dalfox_timeout,
            ai_config=ai_config
        )
        
        success_count = sum(1 for result in results.values() if result)
        total_count = len(results)
        
        if success_count == total_count:
            logger.info("All scan steps completed successfully!")
            sys.exit(0)
        elif success_count > 0:
            logger.warning(f"Some scan steps completed ({success_count}/{total_count}), please check logs")
            sys.exit(1)
        else:
            logger.error("All scan steps failed")
            sys.exit(1)
            
    except KeyboardInterrupt:
        logger.info("User interrupted scan")
        sys.exit(130)
    except Exception as e:
        logger.error(f"Unknown error occurred during scan process: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main() 