"""
AI Analyzer Module for Xsscaner
Provides intelligent analysis of XSS scan results using LLM backends.

Supports:
- Ollama (local) via /api/generate
- OpenAI-compatible API (remote) via /v1/chat/completions

Features:
- Vulnerability explanation and classification
- False positive assessment
- Injection point recommendations
- Fix/remediation suggestions
"""

import json
import logging
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

logger = logging.getLogger(__name__)


# ============================================================================
# Configuration
# ============================================================================

@dataclass
class AIAnalyzerConfig:
    enabled: bool = False
    backend: str = "ollama"  # "ollama" or "api"
    # Ollama settings
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_timeout: int = 120
    # API settings
    api_base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    api_model: str = "gpt-4o-mini"
    api_timeout: int = 300
    # General
    language: str = "zh"
    max_tokens: int = 8192

    @classmethod
    def from_dict(cls, data: dict) -> "AIAnalyzerConfig":
        """Load config from a dict (e.g. parsed from ai_config.json)."""
        ollama = data.get("ollama", {})
        api = data.get("api", {})
        analysis = data.get("analysis", {})
        return cls(
            enabled=data.get("enabled", False),
            backend=data.get("backend", "ollama"),
            ollama_base_url=ollama.get("base_url", "http://localhost:11434"),
            ollama_model=ollama.get("model", "qwen2.5:7b"),
            ollama_timeout=ollama.get("timeout", 120),
            api_base_url=api.get("base_url", "https://api.openai.com/v1"),
            api_key=api.get("api_key", ""),
            api_model=api.get("model", "gpt-4o-mini"),
            api_timeout=api.get("timeout", 300),
            language=analysis.get("language", data.get("language", "zh")),
            max_tokens=analysis.get("max_tokens", data.get("max_tokens", 8192)),
        )

    def to_dict(self) -> dict:
        """Serialize to ai_config.json format."""
        return {
            "enabled": self.enabled,
            "backend": self.backend,
            "ollama": {
                "base_url": self.ollama_base_url,
                "model": self.ollama_model,
                "timeout": self.ollama_timeout,
            },
            "api": {
                "base_url": self.api_base_url,
                "api_key": self.api_key,
                "model": self.api_model,
                "timeout": self.api_timeout,
            },
            "language": self.language,
            "max_tokens": self.max_tokens,
        }


def load_ai_config(config_path: str = "ai_config.json") -> AIAnalyzerConfig:
    """Load AI config from JSON file, falling back to defaults."""
    path = Path(config_path)
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            logger.info(f"Loaded AI config from {config_path}")
            return AIAnalyzerConfig.from_dict(data)
        except Exception as e:
            logger.warning(f"Failed to load AI config from {config_path}: {e}")
    return AIAnalyzerConfig()


def save_ai_config(config: AIAnalyzerConfig, config_path: str = "ai_config.json"):
    """Save AI config to JSON file."""
    path = Path(config_path)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(config.to_dict(), f, indent=2, ensure_ascii=False)
        logger.info(f"Saved AI config to {config_path}")
    except Exception as e:
        logger.error(f"Failed to save AI config: {e}")


# ============================================================================
# Prompts
# ============================================================================

SYSTEM_PROMPT_ZH = """你是一名资深Web安全专家，专精于XSS（跨站脚本）漏洞分析。

你的任务是分析扫描工具报告的XSS漏洞，提供专业的安全评估。

请严格按照以下JSON格式返回结果，不要添加任何额外文本：
```json
{
  "results": [
    {
      "index": 0,
      "explanation": "漏洞类型和原理的简要说明",
      "is_false_positive": false,
      "fp_confidence": 2,
      "false_positive_reason": "判断为真/假漏洞的理由",
      "impact": "攻击者可能造成的危害",
      "fix": "具体的修复建议"
    }
  ]
}
```

字段说明：
- explanation: 解释这是什么类型的XSS（反射型/存储型/DOM型），以及触发原理
- is_false_positive: 基于证据判断是否为误报（true=误报，true=真实漏洞）
- fp_confidence: 误报判断的置信度（1-10，1=非常不确定，10=非常确定）
- false_positive_reason: 判断理由
- impact: 如果被利用可能造成的影响
- fix: 针对该漏洞的具体修复方案"""

SYSTEM_PROMPT_EN = """You are a senior web security expert specializing in XSS (Cross-Site Scripting) vulnerability analysis.

Your task is to analyze XSS vulnerabilities reported by scanning tools and provide professional security assessments.

Return results strictly in the following JSON format, with no additional text:
```json
{
  "results": [
    {
      "index": 0,
      "explanation": "Brief explanation of vulnerability type and mechanism",
      "is_false_positive": false,
      "fp_confidence": 2,
      "false_positive_reason": "Reasoning for true/false positive judgment",
      "impact": "Potential impact if exploited",
      "fix": "Specific remediation suggestion"
    }
  ]
}
```

Field descriptions:
- explanation: What type of XSS (Reflected/Stored/DOM-based) and how it triggers
- is_false_positive: Whether this is likely a false positive (true=false positive, true=true positive)
- fp_confidence: Confidence in the FP judgment (1-10, 1=very uncertain, 10=very certain)
- false_positive_reason: Reasoning behind the judgment
- impact: What an attacker could achieve
- fix: Specific remediation for this vulnerability"""


def _build_vuln_analysis_user_prompt(vulns: list[dict], language: str) -> str:
    """Build user prompt for batch vulnerability analysis."""
    vuln_list = []
    for i, v in enumerate(vulns):
        entry = {
            "index": i,
            "url": v.get("url", v.get("injection_point", "N/A")),
            "parameter": v.get("parameter", "N/A"),
            "payload": v.get("payload", v.get("best_payload", "N/A")),
            "severity": v.get("severity", "Unknown"),
            "type": v.get("type", ""),
            "source": v.get("source", "Unknown"),
            "evidence": (v.get("evidence", "") or "")[:200],
            "cwe": v.get("cwe", ""),
            "confidence": v.get("confidence", 0),
        }
        vuln_list.append(entry)

    vuln_json = json.dumps(vuln_list, indent=2, ensure_ascii=False)

    if language == "zh":
        return f"""请分析以下 {len(vulns)} 个XSS漏洞扫描结果：

{vuln_json}

请对每个漏洞进行分析，返回JSON结果。"""
    else:
        return f"""Please analyze the following {len(vulns)} XSS vulnerability scan results:

{vuln_json}

Analyze each vulnerability and return JSON results."""


def _build_injection_point_prompt(urls: list[str], language: str) -> str:
    """Build prompt for injection point recommendation."""
    url_list = "\n".join(f"  {i+1}. {u}" for i, u in enumerate(urls[:30]))

    if language == "zh":
        return f"""以下是目标网站发现的URL列表，请按XSS测试优先级排序，并推荐最有价值的注入点。

URL列表：
{url_list}

请返回JSON格式：
```json
{{
  "recommendations": [
    {{
      "url": "推荐的URL",
      "priority": 1,
      "reason": "推荐理由"
    }}
  ]
}}
```
最多推荐10个，按优先级排序。"""
    else:
        return f"""Here are URLs found on the target site. Rank them by XSS testing priority and recommend the most valuable injection points.

URL list:
{url_list}

Return JSON format:
```json
{{
  "recommendations": [
    {{
      "url": "recommended URL",
      "priority": 1,
      "reason": "reason for recommendation"
    }}
  ]
}}
```
Recommend up to 10, sorted by priority."""


# ============================================================================
# AI Analyzer
# ============================================================================

class AIAnalyzer:
    """AI-powered analysis engine for XSS scan results."""

    def __init__(self, config: AIAnalyzerConfig):
        self.config = config
        if config.backend == "ollama":
            self.base_url = config.ollama_base_url.rstrip("/")
            self.model = config.ollama_model
            self.timeout = config.ollama_timeout
        else:
            self.base_url = config.api_base_url.rstrip("/")
            self.model = config.api_model
            self.timeout = config.api_timeout

    # ---- Backend calls ----

    def _call_ollama(self, system_prompt: str, user_prompt: str) -> str:
        """Call Ollama API (POST /api/generate)."""
        url = f"{self.base_url}/api/generate"
        # Use chat endpoint for better system prompt support
        chat_url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "options": {
                "num_predict": self.config.max_tokens,
            },
        }
        logger.info(f"Calling Ollama: {chat_url} (model={self.model})")

        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(chat_url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("message", {}).get("content", "")

    def _call_api(self, system_prompt: str, user_prompt: str) -> str:
        """Call OpenAI-compatible API (POST /chat/completions)."""
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
        }
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": self.config.max_tokens,
            "max_completion_tokens": self.config.max_tokens,
            "temperature": 0.3,
        }
        logger.info(f"Calling API: {url} (model={self.model})")

        with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
            resp = client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            raw_body = resp.text
            logger.info(f"API raw response length: {len(raw_body)} chars")

            # Check if response is HTML (wrong URL / not an API endpoint)
            content_type = resp.headers.get("content-type", "")
            if "text/html" in content_type or raw_body.lstrip().startswith(("<!DOCTYPE", "<html")):
                logger.error(f"API returned HTML instead of JSON. The URL '{url}' is likely incorrect.")
                raise RuntimeError(
                    f"API endpoint returned HTML page instead of JSON. "
                    f"Please check your API base URL (current: {self.base_url}). "
                    f"Common format: https://api.example.com/v1"
                )

            try:
                data = resp.json()
            except Exception as e:
                logger.error(f"Failed to parse response as JSON: {e}")
                raise RuntimeError(f"API returned non-JSON response: {e}")
            logger.info(f"API response keys: {list(data.keys())}")

            # Standard OpenAI format
            if "choices" in data and data["choices"]:
                choice = data["choices"][0]
                finish_reason = choice.get("finish_reason", "")
                usage = data.get("usage", {})
                reasoning_tokens = usage.get("completion_tokens_details", {}).get("reasoning_tokens", 0)

                # Try message.content (standard)
                message = choice.get("message")
                if isinstance(message, dict):
                    content = message.get("content")
                    if content:
                        return content

                # Try choices[0].content or choices[0].text
                for key in ("content", "text"):
                    content = choice.get(key)
                    if content:
                        return content

                # Check for reasoning model token exhaustion
                if finish_reason == "length" and reasoning_tokens > 0:
                    raise RuntimeError(
                        f"Reasoning model used all {self.config.max_tokens} tokens for internal reasoning, "
                        f"leaving none for the response. Please increase max_tokens in ai_config.json "
                        f"(current: {self.config.max_tokens}, recommended: 8192 or higher for reasoning models)."
                    )
                elif finish_reason == "length":
                    raise RuntimeError(
                        f"Response was truncated at {self.config.max_tokens} tokens. "
                        f"Please increase max_tokens in ai_config.json."
                    )

            # Some APIs return {result: "..."} or {response: "..."}
            for key in ("result", "response", "output", "text", "content"):
                if key in data and isinstance(data[key], str) and data[key]:
                    logger.info(f"Found content in data['{key}']")
                    return data[key]

            # Fallback: try to find any string value in the response
            for key in ("result", "response", "output", "text", "content"):
                if key in data and isinstance(data[key], str) and data[key]:
                    return data[key]

            logger.error(f"Cannot extract content from API response: {json.dumps(data, ensure_ascii=False)[:500]}")
            raise ValueError(f"Cannot extract content from API response, keys: {list(data.keys())}")

    def _chat(self, system_prompt: str, user_prompt: str) -> str:
        """Dispatch to the appropriate backend."""
        if self.config.backend == "ollama":
            return self._call_ollama(system_prompt, user_prompt)
        else:
            return self._call_api(system_prompt, user_prompt)

    @staticmethod
    def _extract_json(text: str) -> dict:
        """Extract JSON from LLM response (handles markdown code blocks)."""
        if not text or not text.strip():
            raise ValueError("Empty response from AI")

        text = text.strip()

        # Try to find JSON in code blocks
        json_match = re.search(r'```(?:json)?\s*\n?(.*?)\n?```', text, re.DOTALL)
        if json_match:
            candidate = json_match.group(1).strip()
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass

        # Try to find a JSON object by brace matching
        start = text.find('{')
        if start != -1:
            depth = 0
            for i in range(start, len(text)):
                if text[i] == '{':
                    depth += 1
                elif text[i] == '}':
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(text[start:i+1])
                        except json.JSONDecodeError:
                            break

        # Try to find a JSON array
        start = text.find('[')
        if start != -1:
            depth = 0
            for i in range(start, len(text)):
                if text[i] == '[':
                    depth += 1
                elif text[i] == ']':
                    depth -= 1
                    if depth == 0:
                        try:
                            result = json.loads(text[start:i+1])
                            # Wrap array in expected format
                            if isinstance(result, list):
                                return {"results": result}
                            return result
                        except json.JSONDecodeError:
                            break

        # Last resort: try the whole text
        return json.loads(text)

    # ---- Public analysis methods ----

    def analyze_vulnerabilities(self, vulns: list[dict]) -> dict:
        """
        Batch analyze vulnerabilities.
        Returns dict with 'results' list matching input order.
        """
        if not vulns:
            return {"results": [], "model": self.model, "backend": self.config.backend}

        system_prompt = SYSTEM_PROMPT_ZH if self.config.language == "zh" else SYSTEM_PROMPT_EN
        user_prompt = _build_vuln_analysis_user_prompt(vulns, self.config.language)
        raw_response = ""

        try:
            raw_response = self._chat(system_prompt, user_prompt)
            logger.info(f"AI response received ({len(raw_response)} chars)")
            if not raw_response or not raw_response.strip():
                raise ValueError("AI returned empty response")

            parsed = self._extract_json(raw_response)
            results = parsed.get("results", [])

            # Ensure we have results for each vulnerability
            if len(results) < len(vulns):
                logger.warning(
                    f"AI returned {len(results)} results for {len(vulns)} vulnerabilities, "
                    "padding with defaults"
                )
                for i in range(len(results), len(vulns)):
                    results.append({
                        "index": i,
                        "explanation": "AI analysis incomplete",
                        "is_false_positive": False,
                        "fp_confidence": 5,
                        "false_positive_reason": "Analysis incomplete",
                        "impact": "Unknown",
                        "fix": "Apply context-aware output encoding",
                    })

            # Merge AI results back with original vulnerability data
            enriched = []
            for i, vuln in enumerate(vulns):
                ai_result = results[i] if i < len(results) else {}
                entry = {
                    "index": i,
                    "url": vuln.get("url", vuln.get("injection_point", "")),
                    "parameter": vuln.get("parameter", ""),
                    "payload": vuln.get("payload", vuln.get("best_payload", "")),
                    "severity": vuln.get("severity", "Unknown"),
                    "source": vuln.get("source", "Unknown"),
                    "explanation": ai_result.get("explanation", ""),
                    "is_false_positive": ai_result.get("is_false_positive", False),
                    "fp_confidence": ai_result.get("fp_confidence", 5),
                    "false_positive_reason": ai_result.get("false_positive_reason", ""),
                    "impact": ai_result.get("impact", ""),
                    "fix": ai_result.get("fix", ""),
                }
                enriched.append(entry)

            return {
                "model": self.model,
                "backend": self.config.backend,
                "analyzed_at": datetime.now().isoformat(),
                "total_analyzed": len(enriched),
                "results": enriched,
            }

        except httpx.HTTPStatusError as e:
            logger.error(f"AI API HTTP error: {e.response.status_code} - {e.response.text[:200]}")
            raise RuntimeError(f"AI API error ({e.response.status_code}): {e.response.text[:200]}")
        except httpx.ConnectError:
            backend_name = "Ollama" if self.config.backend == "ollama" else "API"
            url = self.base_url
            raise RuntimeError(
                f"Cannot connect to {backend_name} at {url}. "
                f"Please ensure the service is running."
            )
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse AI response as JSON: {e}")
            logger.error(f"Raw response ({len(raw_response)} chars): {raw_response[:300]}")
            raise RuntimeError(f"AI returned invalid JSON: {e}")
        except ValueError as e:
            logger.error(f"AI response error: {e}")
            logger.error(f"Raw response ({len(raw_response)} chars): {raw_response[:300]}")
            raise RuntimeError(f"AI response error: {e}")
        except Exception as e:
            logger.error(f"AI analysis failed: {e}")
            raise

    def recommend_injection_points(self, injectable_urls: list[str]) -> dict:
        """Analyze URLs and recommend the best injection points for testing."""
        if not injectable_urls:
            return {"recommendations": []}

        system_prompt = SYSTEM_PROMPT_ZH if self.config.language == "zh" else SYSTEM_PROMPT_EN
        user_prompt = _build_injection_point_prompt(injectable_urls, self.config.language)

        try:
            raw_response = self._chat(system_prompt, user_prompt)
            parsed = self._extract_json(raw_response)
            return parsed
        except Exception as e:
            logger.error(f"Injection point recommendation failed: {e}")
            raise

    def generate_fix_suggestions(self, vulns: list[dict]) -> dict:
        """Generate detailed fix suggestions for confirmed vulnerabilities."""
        if not vulns:
            return {"fixes": []}

        if self.config.language == "zh":
            system_prompt = "你是一名Web安全修复专家。请为以下XSS漏洞提供详细的修复方案，包括代码示例。"
        else:
            system_prompt = "You are a web security remediation expert. Provide detailed fix suggestions for the following XSS vulnerabilities, including code examples."

        vuln_summary = json.dumps([
            {
                "url": v.get("url", ""),
                "parameter": v.get("parameter", ""),
                "payload": v.get("payload", ""),
                "type": v.get("type", ""),
                "severity": v.get("severity", ""),
            }
            for v in vulns
        ], indent=2, ensure_ascii=False)

        user_prompt = vuln_summary

        try:
            raw_response = self._chat(system_prompt, user_prompt)
            return {"raw_response": raw_response, "model": self.model}
        except Exception as e:
            logger.error(f"Fix suggestion generation failed: {e}")
            raise


# ============================================================================
# Standalone report generation
# ============================================================================

def generate_ai_report(analysis_result: dict, output_path: Path):
    """Generate human-readable AI analysis report."""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("XSS AI Analysis Report\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"Model: {analysis_result.get('model', 'Unknown')}\n")
        f.write(f"Backend: {analysis_result.get('backend', 'Unknown')}\n")
        f.write(f"Analyzed at: {analysis_result.get('analyzed_at', 'Unknown')}\n")
        f.write(f"Total analyzed: {analysis_result.get('total_analyzed', 0)}\n\n")

        results = analysis_result.get("results", [])
        for i, r in enumerate(results, 1):
            f.write(f"--- Vulnerability #{i} ---\n")
            f.write(f"  URL: {r.get('url', 'N/A')}\n")
            f.write(f"  Parameter: {r.get('parameter', 'N/A')}\n")
            f.write(f"  Payload: {r.get('payload', 'N/A')}\n")
            f.write(f"  Severity: {r.get('severity', 'N/A')}\n")
            f.write(f"  Source: {r.get('source', 'N/A')}\n\n")

            f.write(f"  [Explanation]\n  {r.get('explanation', 'N/A')}\n\n")

            fp = r.get("is_false_positive", False)
            fp_conf = r.get("fp_confidence", 5)
            fp_label = "FALSE POSITIVE" if fp else "TRUE POSITIVE"
            f.write(f"  [Assessment] {fp_label} (confidence: {fp_conf}/10)\n")
            f.write(f"  {r.get('false_positive_reason', '')}\n\n")

            f.write(f"  [Impact]\n  {r.get('impact', 'N/A')}\n\n")
            f.write(f"  [Fix Suggestion]\n  {r.get('fix', 'N/A')}\n\n")
            f.write("-" * 60 + "\n\n")
