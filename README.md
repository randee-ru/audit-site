# Site Audit MVP

MVP-скрипт для автоматического аудита списка сайтов и формирования отчета в `HTML + CSV + JSON`.

## Что проверяет

- доступность сайта, статус, финальный URL, SSL и время ответа;
- age-gate / 18+ сигналы и возможный обход;
- ошибки браузерной консоли и битые ресурсы через Playwright;
- базовые проблемы верстки и скриншоты desktop/mobile;
- базовые security-проверки и открытые технические пути;
- SEO-поля и тестовый контент;
- простые performance-метрики, включая скорость загрузки;
- проверку, оптимизированы изображения или нет;
- risk scoring `0-100` и уровни риска.

## Структура

```text
site-audit/
  audit.py
  sites.txt
  requirements.txt
  README.md
  reports/
  screenshots/
  raw_logs/
```

## Требования

- Python 3.11+
- Chromium для Playwright

## Установка

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m playwright install chromium
```

## Подготовка списка сайтов

В `sites.txt` должен быть один URL или домен на строку.
Если схема не указана, скрипт автоматически подставит `https://`.
Для актуального списка брендов UTGC можно брать домены со страницы [utgc.ru/site](https://utgc.ru/site/).

Пример:

```text
rupeppers.ru
captainjeanlafitte.utgc.ru
gift.utgc.ru
```

## Запуск

```bash
python audit.py --sites sites.txt --out reports --timeout 30 --mobile --desktop
```

## Ubuntu Server

Для Ubuntu Server подготовлены отдельные скрипты:

```bash
chmod +x install_ubuntu.sh run_audit.sh
./install_ubuntu.sh
./run_audit.sh
```

Что делает `install_ubuntu.sh`:

- ставит системные зависимости для Playwright Chromium;
- создает `.venv`;
- ставит Python-зависимости;
- ставит `chromium` для Playwright.

Что делает `run_audit.sh`:

- запускает аудит через `.venv/bin/python`;
- не зависит от системного `python`/`pip`;
- по умолчанию использует `sites.txt` и пишет в `reports/`.

Пример ручного запуска на сервере:

```bash
git clone https://github.com/randee-ru/audit-site.git
cd audit-site
chmod +x install_ubuntu.sh run_audit.sh
./install_ubuntu.sh
./run_audit.sh
```

## Результат

После запуска будут сформированы:

- `reports/report.html` - интерактивный HTML-отчет с summary, фильтрами и деталями;
- `reports/report.csv` - CSV-таблица для Excel;
- `screenshots/` - скриншоты desktop/mobile;
- `raw_logs/` - JSON-лог по каждому сайту.

## Важные замечания по MVP

- скрипт продолжает работу, даже если один из сайтов падает с ошибкой;
- для каждого сайта есть отдельный `try/except` и JSON-лог;
- часть проверок age-gate и утечек данных построена на эвристиках, это MVP, а не полноценный security scanner;
- Playwright запускается в headless-режиме через Chromium.

## Идеи для следующей версии

- отдельная настройка списка критичных доменов и категорий;
- более точная проверка age-gate через сценарии клика и сравнение DOM до/после;
- параллельный аудит сайтов;
- экспорт в XLSX;
- сравнение отчетов между запусками;
- отдельные severity для console errors по типам.
