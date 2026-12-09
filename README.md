# SDLC Security Demo

Навчальний проєкт з інтеграції безпеки в життєвий цикл розробки (**DevSecOps**).
Flask + SQLite застосунок, у якому безпека вбудована в кожен етап SDLC через
автоматизовані перевірки **SAST** і **DAST** у конвеєрі CI/CD.

> ⚠️ **Увага.** Гілка base містить *навмисні* вразливості (SQLi, XSS, слабка
> автентифікація, хибна конфігурація) для демонстрації роботи сканерів безпеки.
> Не використовувати цей код у продакшені.

## Модель життєвого циклу
**DevSecOps** — безпека на кожному етапі:

| Етап SDLC | Безпекова активність | Артефакт |
|-----------|----------------------|----------|
| Вимоги | вимоги безпеки, цілі CIA | `docs/requirements-security.md` |
| Дизайн | модель загроз STRIDE, реєстр ризиків | `docs/threat-model.md`, `docs/risk-register.csv` |
| Реалізація (Build) | SAST: Semgrep, Bandit, pip-audit | `.github/workflows/sast.yml` |
| Тестування (Test) | DAST: OWASP ZAP | `.github/workflows/dast.yml` |
| Впровадження / аудит | підсумковий аудит, рекомендації | `docs/audit-report.md` |

## Структура
```
src/            Flask-застосунок (app.py, db.py, templates/)
.semgrep.yml    власні правила SAST
.github/workflows/  конвеєри SAST і DAST
docs/           документація безпеки (вимоги, модель загроз, реєстр ризиків, процеси)
Dockerfile, docker-compose.yml, Makefile
```

## Запуск локально
```bash
pip install -r requirements.txt
python src/db.py
flask --app src/app.py run
# SAST:  semgrep scan --config .semgrep.yml src ; bandit -r src ; pip-audit -r requirements.txt
# DAST:  make zap   (OWASP ZAP Baseline проти http://127.0.0.1:5000)
```

Автор: **Терещенко В. В.**, група БІКСб-12340.д.
