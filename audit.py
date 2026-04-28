#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import socket
import ssl
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pandas as pd
import typer
from bs4 import BeautifulSoup
from jinja2 import Template
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright
from rich.console import Console
from rich.table import Table

app = typer.Typer(add_completion=False, help="Audit websites and build HTML/CSV reports.")
console = Console()

AGE_GATE_PATTERNS = [
    r"\b18\+\b",
    r"вам есть 18",
    r"подтвердите возраст",
    r"я старше 18",
    r"\bage\b",
    r"age-gate",
]
TEST_CONTENT_PATTERNS = [
    r"hello world",
    r"just another",
    r"\btilda\b",
    r"\btest\b",
    r"\bdemo\b",
    r"lorem ipsum",
]
EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)
PHONE_RE = re.compile(r"(\+?\d[\d\-\(\) ]{8,}\d)")
JSON_HINT_RE = re.compile(r"__INITIAL_STATE__|application/json|\"email\"|\"phone\"|\"token\"", re.I)


@dataclass
class SiteAuditResult:
    input_url: str
    normalized_url: str
    status_code: int | None = None
    final_url: str | None = None
    scheme: str | None = None
    response_time_ms: float | None = None
    ssl_present: bool = False
    ssl_error: str | None = None
    availability_ok: bool = False
    browser_ok: bool = False
    page_title: str | None = None
    meta_description: str | None = None
    canonical: str | None = None
    h1: str | None = None
    robots_meta: str | None = None
    age_gate_signals: list[str] = field(default_factory=list)
    age_gate_overlay: bool = False
    age_gate_blocks_content: bool = False
    age_gate_bypass_possible: bool = False
    age_gate_status: str = "WARNING"
    js_errors: list[str] = field(default_factory=list)
    network_errors: list[str] = field(default_factory=list)
    layout_issues: list[str] = field(default_factory=list)
    security_issues: list[str] = field(default_factory=list)
    seo_issues: list[str] = field(default_factory=list)
    performance_issues: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    page_weight_kb: float = 0.0
    request_count: int = 0
    page_load_time_ms: float | None = None
    resources_over_1mb: list[str] = field(default_factory=list)
    videos_over_5mb: list[str] = field(default_factory=list)
    images_over_1mb: list[str] = field(default_factory=list)
    image_optimization_issues: list[str] = field(default_factory=list)
    images_optimized: bool | None = None
    horizontal_scroll_desktop: bool = False
    horizontal_scroll_mobile: bool = False
    body_wider_than_viewport: bool = False
    low_text_content: bool = False
    broken_page: bool = False
    exposed_paths: dict[str, int | str] = field(default_factory=dict)
    robots_txt: bool = False
    sitemap_xml: bool = False
    index_of: bool = False
    exposed_data_patterns: list[str] = field(default_factory=list)
    legal_risk: str = "low"
    tech_risk: str = "low"
    security_risk: str = "low"
    seo_risk: str = "low"
    overall_risk: str = "low"
    risk_score: int = 0
    desktop_screenshot: str | None = None
    mobile_screenshot: str | None = None
    errors: list[str] = field(default_factory=list)


HTML_TEMPLATE = Template(
    """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Site Audit Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 24px; background: #f6f8fb; color: #1b1f24; }
    h1, h2 { margin-bottom: 12px; }
    .summary { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }
    .card { background: white; border-radius: 10px; padding: 16px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
    .card strong { display: block; font-size: 28px; margin-top: 4px; }
    .filters { margin-bottom: 16px; display: flex; gap: 12px; flex-wrap: wrap; }
    input, select { padding: 8px 10px; border: 1px solid #d0d7de; border-radius: 8px; }
    table { width: 100%; border-collapse: collapse; background: white; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
    th, td { padding: 10px; border-bottom: 1px solid #e5e7eb; vertical-align: top; text-align: left; }
    th { position: sticky; top: 0; background: #f0f4f8; z-index: 1; }
    .risk-low { color: #0a7a33; font-weight: 700; }
    .risk-medium { color: #a56600; font-weight: 700; }
    .risk-high { color: #c44500; font-weight: 700; }
    .risk-critical { color: #b42318; font-weight: 700; }
    details { background: #fff; margin-top: 14px; padding: 12px 14px; border-radius: 10px; box-shadow: 0 1px 4px rgba(0,0,0,0.06); }
    summary { cursor: pointer; font-weight: 700; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 12px; }
    .img-box img { max-width: 100%; border: 1px solid #d0d7de; border-radius: 6px; }
    ul { margin-top: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, monospace; }
  </style>
</head>
<body>
  <h1>Site Audit Report</h1>
  <div class="summary">
    <div class="card">Всего сайтов<strong>{{ summary.total }}</strong></div>
    <div class="card">Критичных<strong>{{ summary.critical }}</strong></div>
    <div class="card">Высокий риск<strong>{{ summary.high }}</strong></div>
    <div class="card">Средний риск<strong>{{ summary.medium }}</strong></div>
    <div class="card">Нормальных<strong>{{ summary.low }}</strong></div>
  </div>

  <div class="filters">
    <input id="search" placeholder="Поиск по URL">
    <select id="riskFilter">
      <option value="">Все уровни риска</option>
      <option value="critical">critical</option>
      <option value="high">high</option>
      <option value="medium">medium</option>
      <option value="low">low</option>
    </select>
  </div>

  <table id="auditTable">
    <thead>
      <tr>
        <th>URL</th>
        <th>Статус</th>
        <th>Final URL</th>
        <th>Age-gate</th>
        <th>Риск</th>
        <th>Score</th>
        <th>Ошибки</th>
      </tr>
    </thead>
    <tbody>
      {% for site in sites %}
      <tr data-url="{{ site.normalized_url|lower }}" data-risk="{{ site.overall_risk }}">
        <td class="mono">{{ site.normalized_url }}</td>
        <td>{{ site.status_code or 'n/a' }}</td>
        <td class="mono">{{ site.final_url or 'n/a' }}</td>
        <td>{{ site.age_gate_status }}</td>
        <td class="risk-{{ site.overall_risk }}">{{ site.overall_risk }}</td>
        <td>{{ site.risk_score }}</td>
        <td>{{ (site.errors + site.js_errors + site.network_errors + site.layout_issues + site.security_issues + site.seo_issues + site.performance_issues)[:5] | join('; ') }}</td>
      </tr>
      <tr>
        <td colspan="7">
          <details>
            <summary>Детали: {{ site.normalized_url }}</summary>
            <div class="grid">
              <div>
                <p><strong>URL:</strong> <span class="mono">{{ site.final_url or site.normalized_url }}</span></p>
                <p><strong>Статус:</strong> {{ site.status_code or 'n/a' }} / {{ site.scheme or 'n/a' }}</p>
                <p><strong>Итоговый риск:</strong> <span class="risk-{{ site.overall_risk }}">{{ site.overall_risk }}</span> ({{ site.risk_score }}/100)</p>
                <p><strong>Риски:</strong> legal={{ site.legal_risk }}, tech={{ site.tech_risk }}, security={{ site.security_risk }}, seo={{ site.seo_risk }}</p>
                <p><strong>Title:</strong> {{ site.page_title or 'n/a' }}</p>
                <p><strong>H1:</strong> {{ site.h1 or 'n/a' }}</p>
                <p><strong>Description:</strong> {{ site.meta_description or 'n/a' }}</p>
                <p><strong>Скорость загрузки:</strong> {{ site.page_load_time_ms or 'n/a' }} ms</p>
                <p><strong>Картинки оптимизированы:</strong> {% if site.images_optimized is sameas true %}да{% elif site.images_optimized is sameas false %}нет{% else %}n/a{% endif %}</p>
                <p><strong>Рекомендации:</strong></p>
                <ul>{% for item in site.recommendations %}<li>{{ item }}</li>{% endfor %}</ul>
                <p><strong>Найденные ошибки:</strong></p>
                <ul>{% for item in site.errors + site.js_errors + site.network_errors + site.layout_issues + site.security_issues + site.seo_issues + site.performance_issues %}<li>{{ item }}</li>{% endfor %}</ul>
              </div>
              <div>
                <div class="img-box">
                  {% if site.desktop_screenshot %}<p><strong>Desktop</strong><br><img src="../{{ site.desktop_screenshot }}" alt="desktop screenshot"></p>{% endif %}
                  {% if site.mobile_screenshot %}<p><strong>Mobile</strong><br><img src="../{{ site.mobile_screenshot }}" alt="mobile screenshot"></p>{% endif %}
                </div>
              </div>
            </div>
          </details>
        </td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <script>
    const search = document.getElementById('search');
    const riskFilter = document.getElementById('riskFilter');
    const rows = Array.from(document.querySelectorAll('#auditTable tbody tr'));
    function applyFilters() {
      const query = search.value.toLowerCase();
      const risk = riskFilter.value;
      for (let i = 0; i < rows.length; i += 2) {
        const main = rows[i];
        const details = rows[i + 1];
        const matchQuery = main.dataset.url.includes(query);
        const matchRisk = !risk || main.dataset.risk === risk;
        const visible = matchQuery && matchRisk;
        main.style.display = visible ? '' : 'none';
        details.style.display = visible ? '' : 'none';
      }
    }
    search.addEventListener('input', applyFilters);
    riskFilter.addEventListener('change', applyFilters);
  </script>
</body>
</html>
"""
)


def normalize_url(raw_url: str) -> str:
    raw_url = raw_url.strip()
    if not raw_url:
        return raw_url
    if not re.match(r"^https?://", raw_url, re.I):
        return f"https://{raw_url}"
    return raw_url


def safe_filename(url: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", urlparse(url).netloc or url)


def classify_risk(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def map_bucket(score: int) -> str:
    return classify_risk(score)


def fetch_ssl_info(hostname: str, port: int = 443) -> tuple[bool, str | None]:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True, None
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def text_matches(patterns: list[str], text: str) -> list[str]:
    found: list[str] = []
    for pattern in patterns:
        if re.search(pattern, text, re.I):
            found.append(pattern)
    return found


def check_exposed_path(client: httpx.Client, base_url: str, path: str) -> int | str:
    try:
        response = client.get(base_url.rstrip("/") + path)
        return response.status_code
    except Exception as exc:  # noqa: BLE001
        return f"error: {exc}"


def extract_meta(soup: BeautifulSoup, name: str, attr: str = "name") -> str | None:
    node = soup.find("meta", attrs={attr: name})
    return node.get("content", "").strip() if node else None


def audit_http(client: httpx.Client, result: SiteAuditResult) -> tuple[str, BeautifulSoup | None, dict[str, str]]:
    response = client.get(result.normalized_url)
    result.status_code = response.status_code
    result.final_url = str(response.url)
    result.scheme = response.url.scheme
    result.response_time_ms = round(response.elapsed.total_seconds() * 1000, 2)
    result.availability_ok = response.status_code < 400
    if response.url.scheme == "https":
        result.ssl_present, result.ssl_error = fetch_ssl_info(response.url.host or "")
    html = response.text or ""
    return html, BeautifulSoup(html, "html.parser"), dict(response.headers)


def analyze_seo(html: str, soup: BeautifulSoup | None, result: SiteAuditResult) -> None:
    if not soup:
        result.seo_issues.append("HTML не удалось распарсить.")
        return
    result.page_title = soup.title.text.strip() if soup.title and soup.title.text else None
    result.meta_description = extract_meta(soup, "description")
    result.robots_meta = extract_meta(soup, "robots")
    canonical = soup.find("link", attrs={"rel": "canonical"})
    result.canonical = canonical.get("href", "").strip() if canonical else None
    h1 = soup.find("h1")
    result.h1 = h1.get_text(" ", strip=True) if h1 else None

    if not result.page_title:
        result.seo_issues.append("Отсутствует title.")
    if not result.meta_description:
        result.seo_issues.append("Отсутствует meta description.")
    if result.robots_meta and "noindex" in result.robots_meta.lower():
        result.seo_issues.append("Найден robots meta noindex.")
    if not result.canonical:
        result.seo_issues.append("Отсутствует canonical.")
    if not result.h1:
        result.seo_issues.append("Отсутствует H1.")

    matches = text_matches(TEST_CONTENT_PATTERNS, html.lower())
    if matches:
        result.seo_issues.append(f"Найден тестовый контент: {', '.join(sorted(set(matches)))}.")


def analyze_age_gate(html: str, result: SiteAuditResult, browser_data: dict[str, Any]) -> None:
    lowered = html.lower()
    result.age_gate_signals = text_matches(AGE_GATE_PATTERNS, lowered)
    result.age_gate_overlay = bool(browser_data.get("overlay"))
    result.age_gate_blocks_content = bool(browser_data.get("blocks_content"))
    result.age_gate_bypass_possible = bool(browser_data.get("bypass_possible"))

    if not result.age_gate_signals and not result.age_gate_overlay:
        result.age_gate_status = "CRITICAL"
        result.recommendations.append("Добавить обязательный age-gate для алкогольного сайта.")
        return

    if result.age_gate_bypass_possible:
        result.age_gate_status = "CRITICAL"
        result.recommendations.append("Сделать невозможным просмотр контента без подтверждения возраста.")
        return

    if result.age_gate_overlay and not result.age_gate_blocks_content:
        result.age_gate_status = "WARNING"
        result.recommendations.append("Проверить блокировку контента под age-gate overlay.")
        return

    result.age_gate_status = "OK"


def analyze_security(client: httpx.Client, html: str, response_headers: dict[str, str], result: SiteAuditResult) -> None:
    server = response_headers.get("server", "")
    x_powered_by = response_headers.get("x-powered-by", "")
    if server:
        result.security_issues.append(f"Server header раскрыт: {server}")
    if x_powered_by:
        result.security_issues.append(f"X-Powered-By раскрыт: {x_powered_by}")
    if "php/7.4" in f"{server} {x_powered_by}".lower():
        result.security_issues.append("Обнаружен PHP 7.4.")

    for path in ["/phpinfo.php", "/info.php", "/test.php", "/admin", "/wp-admin", "/bitrix/admin"]:
        result.exposed_paths[path] = check_exposed_path(client, result.final_url or result.normalized_url, path)

    for path, status in result.exposed_paths.items():
        if status == 200:
            result.security_issues.append(f"Открыт технический путь: {path}")

    result.robots_txt = check_exposed_path(client, result.final_url or result.normalized_url, "/robots.txt") == 200
    result.sitemap_xml = check_exposed_path(client, result.final_url or result.normalized_url, "/sitemap.xml") == 200
    result.index_of = "index of /" in html.lower()

    if not result.robots_txt:
        result.seo_issues.append("Отсутствует robots.txt.")
    if not result.sitemap_xml:
        result.seo_issues.append("Отсутствует sitemap.xml.")
    if result.index_of:
        result.security_issues.append("Найден открытый index of /.")

    exposed_patterns: list[str] = []
    if EMAIL_RE.search(html):
        exposed_patterns.append("email")
    if PHONE_RE.search(html):
        exposed_patterns.append("phone")
    if JSON_HINT_RE.search(html):
        exposed_patterns.append("json/api")
    result.exposed_data_patterns = sorted(set(exposed_patterns))
    if result.exposed_data_patterns:
        result.security_issues.append(
            "Найдены потенциально публичные данные: " + ", ".join(result.exposed_data_patterns)
        )


def analyze_performance(resource_log: list[dict[str, Any]], result: SiteAuditResult) -> None:
    total_bytes = sum(item.get("size", 0) for item in resource_log)
    result.page_weight_kb = round(total_bytes / 1024, 2)
    result.request_count = len(resource_log)

    for item in resource_log:
        size = item.get("size", 0)
        url = item.get("url", "")
        kind = item.get("resource_type", "")
        if size > 1024 * 1024:
            result.resources_over_1mb.append(url)
        if kind == "media" and size > 5 * 1024 * 1024:
            result.videos_over_5mb.append(url)
        if kind == "image" and size > 1024 * 1024:
            result.images_over_1mb.append(url)

    if result.page_weight_kb > 8 * 1024:
        result.performance_issues.append(f"Большой вес страницы: {result.page_weight_kb} KB.")
    if result.request_count > 150:
        result.performance_issues.append(f"Слишком много запросов: {result.request_count}.")
    if result.resources_over_1mb:
        result.performance_issues.append(f"Ресурсы >1 MB: {len(result.resources_over_1mb)}.")
    if result.videos_over_5mb:
        result.performance_issues.append(f"Видео >5 MB: {len(result.videos_over_5mb)}.")
    if result.images_over_1mb:
        result.performance_issues.append(f"Изображения >1 MB: {len(result.images_over_1mb)}.")

    image_issues: list[str] = []
    image_resources = [item for item in resource_log if item.get("resource_type") == "image"]
    modern_image_count = 0
    for item in image_resources:
        url = item.get("url", "").lower()
        size = item.get("size", 0)
        if any(ext in url for ext in [".webp", ".avif", ".svg"]):
            modern_image_count += 1
        if any(ext in url for ext in [".jpg", ".jpeg", ".png"]) and size > 500 * 1024:
            image_issues.append(f"Тяжелое неоптимизированное изображение: {item.get('url', '')}")
        if size > 1024 * 1024:
            image_issues.append(f"Критически тяжелое изображение: {item.get('url', '')}")

    if image_resources:
        legacy_ratio = 1 - (modern_image_count / len(image_resources))
        if legacy_ratio > 0.8 and len(image_resources) >= 3:
            image_issues.append("Большинство изображений в legacy-форматах без явной оптимизации.")
        result.images_optimized = len(image_issues) == 0
    else:
        result.images_optimized = None

    result.image_optimization_issues = image_issues[:20]
    if result.image_optimization_issues:
        result.performance_issues.append(
            f"Есть признаки неоптимизированных изображений: {len(result.image_optimization_issues)}."
        )


def safe_page_goto(page, url: str, timeout_ms: int) -> str:
    strategies = [
        ("networkidle", timeout_ms),
        ("load", min(timeout_ms, 20000)),
        ("domcontentloaded", min(timeout_ms, 15000)),
    ]
    last_error: Exception | None = None
    for wait_until, current_timeout in strategies:
        try:
            page.goto(url, wait_until=wait_until, timeout=current_timeout)
            return wait_until
        except PlaywrightError as exc:
            last_error = exc
    raise last_error or PlaywrightError(f"Could not load page: {url}")


def inspect_browser_page(page, url: str, screenshots_dir: Path, slug: str, take_desktop: bool, take_mobile: bool) -> dict[str, Any]:
    js_errors: list[str] = []
    network_errors: list[str] = []
    resource_log: list[dict[str, Any]] = []

    def on_console(msg) -> None:
        if msg.type == "error":
            js_errors.append(msg.text)

    def on_page_error(exc) -> None:
        js_errors.append(str(exc))

    def on_response(response) -> None:
        try:
            status = response.status
            resource_type = response.request.resource_type
            body = response.body() if status < 400 else b""
            size = len(body)
            resource_log.append(
                {
                    "url": response.url,
                    "status": status,
                    "resource_type": resource_type,
                    "size": size,
                }
            )
            if status >= 400:
                network_errors.append(f"{status} {response.url}")
        except Exception as exc:  # noqa: BLE001
            network_errors.append(f"response capture error: {exc}")

    def on_request_failed(request) -> None:
        failure = request.failure
        network_errors.append(f"failed {request.resource_type} {request.url} {failure}")

    page.on("console", on_console)
    page.on("pageerror", on_page_error)
    page.on("response", on_response)
    page.on("requestfailed", on_request_failed)

    load_strategy = safe_page_goto(page, url, 30000)
    load_metrics = page.evaluate(
        """() => {
            const nav = performance.getEntriesByType('navigation')[0];
            if (nav) {
                return {
                    loadTimeMs: Math.round(nav.loadEventEnd || nav.duration || 0),
                    domContentLoadedMs: Math.round(nav.domContentLoadedEventEnd || 0)
                };
            }
            return null;
        }"""
    )

    text_content = page.locator("body").inner_text(timeout=5000)
    overlay_count = page.locator(
        "[class*='modal'], [id*='modal'], [class*='overlay'], [class*='popup'], [class*='age']"
    ).count()
    body_wider = page.evaluate("() => document.body.scrollWidth > window.innerWidth")
    horizontal_scroll = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth")
    visible_text_len = len(text_content.strip())
    broken_page = page.locator("body").count() == 0 or visible_text_len == 0
    blocks_content = page.evaluate(
        """() => {
            const bodyText = document.body ? document.body.innerText.trim() : '';
            const ageNode = document.querySelector("[class*='age'], [id*='age'], [class*='modal'], [class*='overlay']");
            return !!ageNode && bodyText.length < 300;
        }"""
    )
    bypass_possible = page.evaluate(
        """() => {
            const text = document.body ? document.body.innerText.toLowerCase() : '';
            const hasAgePrompt = /18\\+|вам есть 18|подтвердите возраст|я старше 18|age-gate|age/.test(text);
            return hasAgePrompt && text.length > 1200;
        }"""
    )

    desktop_path = None
    mobile_path = None
    if take_desktop:
        desktop_path = screenshots_dir / f"{slug}_desktop.png"
        page.set_viewport_size({"width": 1440, "height": 900})
        page.screenshot(path=str(desktop_path), full_page=True)
    if take_mobile:
        mobile_path = screenshots_dir / f"{slug}_mobile.png"
        page.set_viewport_size({"width": 390, "height": 844})
        page.screenshot(path=str(mobile_path), full_page=True)

    return {
        "js_errors": js_errors,
        "network_errors": network_errors,
        "resource_log": resource_log,
        "load_strategy": load_strategy,
        "load_metrics": load_metrics,
        "overlay": overlay_count > 0,
        "blocks_content": blocks_content,
        "bypass_possible": bypass_possible,
        "body_wider_than_viewport": body_wider,
        "horizontal_scroll": horizontal_scroll,
        "visible_text_len": visible_text_len,
        "broken_page": broken_page,
        "desktop_path": desktop_path,
        "mobile_path": mobile_path,
    }


def score_result(result: SiteAuditResult) -> None:
    legal_score = 0
    tech_score = 0
    security_score = 0
    seo_score = 0

    if not result.availability_ok:
        tech_score += 70
    if result.status_code and result.status_code >= 500:
        tech_score += 30
    if result.status_code and result.status_code == 404:
        tech_score += 40
    if result.js_errors:
        tech_score += min(35, 8 * len(result.js_errors))
    if result.network_errors:
        tech_score += min(20, 4 * len(result.network_errors))
    if result.layout_issues:
        tech_score += min(20, 6 * len(result.layout_issues))

    if result.age_gate_status == "CRITICAL":
        legal_score += 90
    elif result.age_gate_status == "WARNING":
        legal_score += 45

    if any("PHP 7.4" in issue for issue in result.security_issues):
        security_score += 60
    if any("/phpinfo.php" in issue or "/info.php" in issue for issue in result.security_issues):
        security_score += 80
    if result.exposed_data_patterns:
        security_score += 80
    security_score += min(30, 8 * len(result.security_issues))

    seo_score += min(50, 10 * len(result.seo_issues))

    result.legal_risk = map_bucket(min(100, legal_score))
    result.tech_risk = map_bucket(min(100, tech_score))
    result.security_risk = map_bucket(min(100, security_score))
    result.seo_risk = map_bucket(min(100, seo_score))
    result.risk_score = min(100, round(max(legal_score, tech_score, security_score, seo_score) * 0.5 + (legal_score + tech_score + security_score + seo_score) * 0.125))
    result.overall_risk = classify_risk(result.risk_score)


def build_recommendations(result: SiteAuditResult) -> None:
    if result.js_errors:
        result.recommendations.append("Исправить JavaScript ошибки в консоли и broken dependencies.")
    if result.network_errors:
        result.recommendations.append("Починить битые ресурсы и ответы 4xx/5xx.")
    if result.layout_issues:
        result.recommendations.append("Проверить адаптивность и убрать горизонтальный скролл.")
    if result.security_issues:
        result.recommendations.append("Закрыть технические страницы и убрать лишние server headers.")
    if result.seo_issues:
        result.recommendations.append("Заполнить базовые SEO-поля и убрать тестовый контент.")
    if result.performance_issues:
        result.recommendations.append("Оптимизировать тяжелые ресурсы и сократить количество запросов.")
    if result.images_optimized is False:
        result.recommendations.append("Сжать изображения и по возможности перевести их в WebP/AVIF.")


def audit_site(
    url: str,
    client: httpx.Client,
    browser,
    reports_dir: Path,
    screenshots_dir: Path,
    raw_logs_dir: Path,
    timeout: int,
    take_mobile: bool,
    take_desktop: bool,
) -> SiteAuditResult:
    normalized_url = normalize_url(url)
    result = SiteAuditResult(input_url=url, normalized_url=normalized_url)
    slug = safe_filename(normalized_url)
    raw_log: dict[str, Any] = {"input_url": url, "normalized_url": normalized_url, "events": []}

    try:
        http_html, soup, response_headers = audit_http(client, result)
        analyze_seo(http_html, soup, result)
        analyze_security(client, http_html, response_headers, result)

        browser_data: dict[str, Any] = {
            "overlay": False,
            "blocks_content": False,
            "bypass_possible": False,
        }
        page = None
        context = None
        try:
            context = browser.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
            page = context.new_page()
            page.set_default_timeout(timeout * 1000)
            browser_data = inspect_browser_page(page, normalized_url, screenshots_dir, slug, take_desktop, take_mobile)
            result.browser_ok = True
            result.desktop_screenshot = (
                str(browser_data["desktop_path"].relative_to(reports_dir.parent)) if browser_data.get("desktop_path") else None
            )
            result.mobile_screenshot = (
                str(browser_data["mobile_path"].relative_to(reports_dir.parent)) if browser_data.get("mobile_path") else None
            )
            result.js_errors = [
                err for err in browser_data["js_errors"]
                if any(token in err.lower() for token in ["arcticmodal", "select2", "swiper", "jquery", "cors", "mixed content", "error"])
            ] or browser_data["js_errors"][:20]
            result.network_errors = browser_data["network_errors"][:30]
            analyze_performance(browser_data["resource_log"], result)
            if browser_data.get("load_metrics"):
                result.page_load_time_ms = browser_data["load_metrics"].get("loadTimeMs")
                if result.page_load_time_ms and result.page_load_time_ms > 5000:
                    result.performance_issues.append(
                        f"Медленная загрузка страницы: {result.page_load_time_ms} ms."
                    )
            result.body_wider_than_viewport = bool(browser_data["body_wider_than_viewport"])
            result.low_text_content = browser_data["visible_text_len"] < 150
            result.broken_page = bool(browser_data["broken_page"])
            result.horizontal_scroll_desktop = bool(browser_data["horizontal_scroll"])
            result.horizontal_scroll_mobile = bool(browser_data["horizontal_scroll"])
            if result.horizontal_scroll_desktop or result.horizontal_scroll_mobile:
                result.layout_issues.append("Обнаружен горизонтальный скролл.")
            if result.body_wider_than_viewport:
                result.layout_issues.append("Body шире viewport.")
            if result.low_text_content:
                result.layout_issues.append("На странице слишком мало текста.")
            if result.broken_page:
                result.layout_issues.append("Страница выглядит пустой или битой.")
            analyze_age_gate(http_html, result, browser_data)
        except PlaywrightError as exc:
            result.errors.append(f"Playwright error: {exc}")
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Browser audit failed: {exc}")
        finally:
            if page:
                try:
                    page.close()
                except Exception:  # noqa: BLE001
                    pass
            if context:
                try:
                    context.close()
                except Exception:  # noqa: BLE001
                    pass

        build_recommendations(result)
        score_result(result)
        raw_log["result"] = asdict(result)
    except Exception as exc:  # noqa: BLE001
        result.errors.append(f"Site audit failed: {exc}")
        result.tech_risk = "critical"
        result.overall_risk = "critical"
        result.risk_score = 100
        raw_log["error"] = str(exc)
        raw_log["result"] = asdict(result)
    finally:
        raw_log_path = raw_logs_dir / f"{slug}.json"
        raw_log_path.write_text(json.dumps(raw_log, ensure_ascii=False, indent=2), encoding="utf-8")

    return result


def render_html_report(results: list[SiteAuditResult], output_path: Path) -> None:
    summary = {
        "total": len(results),
        "critical": sum(1 for item in results if item.overall_risk == "critical"),
        "high": sum(1 for item in results if item.overall_risk == "high"),
        "medium": sum(1 for item in results if item.overall_risk == "medium"),
        "low": sum(1 for item in results if item.overall_risk == "low"),
    }
    output_path.write_text(
        HTML_TEMPLATE.render(summary=summary, sites=[asdict(item) for item in results]),
        encoding="utf-8",
    )


def render_csv_report(results: list[SiteAuditResult], output_path: Path) -> None:
    rows: list[dict[str, Any]] = []
    for item in results:
        payload = asdict(item)
        rows.append(
            {
                key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value
                for key, value in payload.items()
            }
        )
    pd.DataFrame(rows).to_csv(output_path, index=False)


@app.command()
def main(
    sites: Path = typer.Option(..., "--sites", exists=True, readable=True, help="Path to sites.txt"),
    out: Path = typer.Option(Path("reports"), "--out", help="Output directory for reports"),
    timeout: int = typer.Option(30, "--timeout", min=5, help="Per-site timeout in seconds"),
    mobile: bool = typer.Option(True, "--mobile/--no-mobile", help="Capture mobile screenshots"),
    desktop: bool = typer.Option(True, "--desktop/--no-desktop", help="Capture desktop screenshots"),
) -> None:
    out.mkdir(parents=True, exist_ok=True)
    base_dir = out.parent
    screenshots_dir = base_dir / "screenshots"
    raw_logs_dir = base_dir / "raw_logs"
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    raw_logs_dir.mkdir(parents=True, exist_ok=True)

    raw_sites = [line.strip() for line in sites.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not raw_sites:
        raise typer.BadParameter("sites.txt is empty")

    results: list[SiteAuditResult] = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        with httpx.Client(follow_redirects=True, timeout=timeout, headers={"User-Agent": "site-audit-mvp/1.0"}) as client:
            for site in raw_sites:
                console.print(f"[bold blue]Auditing[/bold blue] {site}")
                try:
                    result = audit_site(site, client, browser, out, screenshots_dir, raw_logs_dir, timeout, mobile, desktop)
                except Exception as exc:  # noqa: BLE001
                    normalized = normalize_url(site)
                    result = SiteAuditResult(
                        input_url=site,
                        normalized_url=normalized,
                        errors=[f"Unhandled site error: {exc}"],
                        tech_risk="critical",
                        overall_risk="critical",
                        risk_score=100,
                    )
                results.append(result)
        browser.close()

    render_html_report(results, out / "report.html")
    render_csv_report(results, out / "report.csv")

    table = Table(title="Audit summary")
    table.add_column("URL")
    table.add_column("Status")
    table.add_column("Risk")
    table.add_column("Score")
    for item in results:
        table.add_row(item.normalized_url, str(item.status_code or "n/a"), item.overall_risk, str(item.risk_score))
    console.print(table)
    console.print(f"[green]HTML:[/green] {out / 'report.html'}")
    console.print(f"[green]CSV:[/green] {out / 'report.csv'}")


if __name__ == "__main__":
    app()
