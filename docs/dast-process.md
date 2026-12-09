# DAST: процес динамічного тестування

## Інструмент
**OWASP ZAP 2.17.0**, режим Baseline Scan (пасивне сканування працюючого
застосунку + базові активні перевірки). Локально — через `make zap` (контейнер
`zaproxy/zaproxy`), у CI — через `zaproxy/action-baseline` (workflow
`.github/workflows/dast.yml`).

## Процедура
1. Застосунок запускається локально (`docker-compose up -d app` або `flask run`) чи в CI.
2. ZAP Baseline сканує `http://127.0.0.1:5000`, обходить доступні сторінки й застосовує пасивні та базові активні правила.
3. HTML/Markdown-звіт зберігається як артефакт `zap-report` (локально — у `reports/zap/`).
4. Знахідки заносяться до таблиці нижче із зазначенням рівня критичності та плану виправлення.

## Результати (baseline-версія)
Зведення активного сканування `http://127.0.0.1:5000`: **9 типів тривог**
(31 екземпляр) — High: 1, Medium: 3, Low: 4, Informational: 1.

| Знахідка ZAP | Рівень | OWASP | План |
|---|---|---|---|
| Cross Site Scripting (Reflected) (`/echo`) | Високий | A03 | Issue #2 — екранування + CSP |
| Absence of Anti-CSRF Tokens | Середній | A01 | Issue #6 — анти-CSRF токен |
| Content Security Policy (CSP) Header Not Set | Середній | A05 | Issue #4 — заголовки |
| Missing Anti-clickjacking Header (X-Frame-Options) | Середній | A05 | Issue #4 — заголовки |
| Application Error Disclosure (`/search`) | Низький | A05 | Issue #1/#4 — обробка помилок |
| Information Disclosure – Debug Error Messages | Низький | A05 | Issue #4 — debug off |
| Server Leaks Version Information (`Server`) | Низький | A05 | Issue #4 — прибрати версію |
| X-Content-Type-Options Header Missing | Низький | A05 | Issue #4 — заголовки |
| User Agent Fuzzer | Інформ. | — | не вразливість (шум фазера) |

> Примітка. SQL-ін'єкцію у `/search` ZAP прямо не класифікує як «SQL Injection»,
> а сигналізує через розкриття помилок (Application Error Disclosure). Саму
> ін'єкцію надійно виявляє SAST (Semgrep `python-fstring-sql`, Bandit `B608`) —
> це приклад взаємодоповнюваності статичного й динамічного аналізу.

## Результати (після виправлення)
Повторне сканування виправленої версії: **High: 0, Medium: 0, Low: 0**, лише
інформаційні нотатки. Усунено XSS (екранування + CSP), розкриття помилок і версії
сервера, додано повний набір директив CSP, заголовки `X-Frame-Options` /
`X-Content-Type-Options`, а також анти-CSRF токен. Скорочення вразливостей рівнів
High+Medium+Low — **−100 %** (19 екземплярів → 0). Детальне порівняння — у
`docs/audit-report.md`.
