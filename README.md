# SDLC Security Demo

Навчальний проєкт з інтеграції безпеки в життєвий цикл розробки (**DevSecOps**).
Flask + SQLite застосунок, у якому безпека вбудована в кожен етап SDLC через
автоматизовані перевірки **SAST** і **DAST** у конвеєрі CI/CD.

Гілка `main` містить **виправлену** версію. Початковий (навмисно вразливий) стан
зафіксовано в комітах `init security baseline`; усунення вразливостей — у коміті
`fix(security): …`, який закриває відповідні Issues.

## Модель життєвого циклу — DevSecOps
| Етап SDLC | Безпекова активність | Артефакт |
|-----------|----------------------|----------|
| Вимоги | вимоги безпеки, цілі CIA | `docs/requirements-security.md` |
| Дизайн | модель загроз STRIDE, реєстр ризиків | `docs/threat-model.md`, `docs/risk-register.csv` |
| Реалізація (Build) | SAST: Semgrep, Bandit, pip-audit | `.github/workflows/sast.yml`, `.semgrep.yml` |
| Тестування (Test) | DAST: OWASP ZAP | `.github/workflows/dast.yml` |
| Впровадження / аудит | підсумковий аудит, рекомендації | `docs/audit-report.md` |

## Усунені вразливості (цикл find → issue → fix → verify)
| # | Вразливість | OWASP | Issue | Виправлення |
|---|-------------|-------|-------|-------------|
| R1 | SQL-ін'єкція у `/search` | A03 | #1 | параметризовані запити |
| R2 | Reflected XSS у `/echo` | A03 | #2 | екранування + CSP |
| R3 | Паролі відкритим текстом | A07 | #3 | PBKDF2-хеш, захищені cookie |
| R4 | Вразлива залежність (flask 3.0.3) | A06 | #5 | оновлення до 3.1.3 |
| R5 | Хибна конфігурація | A05 | #4 | заголовки безпеки, debug off, секрет з ENV |
| R6 | Відсутність анти-CSRF | A01 | #6 | анти-CSRF токен у сесії |

**Результат:** SAST — 0 блокувальних знахідок (Semgrep/Bandit), 0 вразливих
залежностей (pip-audit); DAST (OWASP ZAP) — High/Medium/Low **19 → 0**
екземплярів (−100 %). Деталі — у `docs/audit-report.md`.

## Структура
```
src/                Flask-застосунок (app.py, db.py, templates/)
.semgrep.yml        власні правила SAST (SQLi, XSS, debug, hardcoded secret)
.github/workflows/  конвеєри SAST і DAST
docs/               вимоги, модель загроз, реєстр ризиків, процеси, аудит
Dockerfile, docker-compose.yml, Makefile
```

## Запуск локально
```bash
pip install -r requirements.txt
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
python src/db.py
flask --app src/app.py run
# SAST:  semgrep scan --config .semgrep.yml src ; bandit -r src ; pip-audit -r requirements.txt
# DAST:  make zap   (OWASP ZAP Baseline проти http://127.0.0.1:5000)
```

Автор: **Терещенко В. В.**, група БІКСб-12340.д.
