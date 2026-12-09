# SAST: процес статичного тестування та керування звітами

## Інструменти і правила
- **Semgrep** — власні правила (`.semgrep.yml`: `python-fstring-sql`, `flask-unescaped-html-response`, `flask-debug-true`, `hardcoded-secret-default`) + публічні реєстри `p/python`, `p/flask`.
- **Bandit** — типові помилки безпеки у Python (конкатенація SQL, слабка криптографія, `debug=True`).
- **pip-audit** — відомі вразливості (CVE/PYSEC) у залежностях з `requirements.txt`.

## Конвеєр (workflow `.github/workflows/sast.yml`)
1. CI запускає Semgrep, Bandit і pip-audit на кожен `push` і `pull_request`.
2. Результати зберігаються у форматі **SARIF** (для вкладки Security → Code scanning) і текстовому (для артефактів).
3. Короткий підсумок додається до сторінки запуску (GitHub Step Summary).
4. Усі звіти вивантажуються як артефакт `sast-reports`.

## Процедура тріажу і керування задачами
1. Після кожного прогону відповідальний (Security Champion) переглядає звіти сканерів.
2. Для кожної знахідки рівня **ERROR/High/Critical** створюється **GitHub Issue** з міткою `security` і посиланням на правило та файл:рядок.
3. Пріоритезація: критичність (CVSS/рівень правила), експлуатованість, цінність активу.
4. Виправлення виконується в окремому коміті/PR, повідомлення якого містить `Closes #N` — Issue закривається автоматично при злитті в основну гілку.
5. Простежуваність: Issue ↔ правило сканера ↔ коміт із виправленням ↔ повторний «зелений» прогін SAST.

## Відповідність знахідок і задач
| Знахідка SAST | Правило / інструмент | Issue | Виправлення |
|---|---|---|---|
| SQL-ін'єкція у `/search` | Semgrep `python-fstring-sql`, Bandit | #1 | FIX #1 (параметризація) |
| XSS у `/echo` | Semgrep `flask-unescaped-html-response` | #2 | FIX #2 (екранування) |
| Паролі відкритим текстом | огляд `db.py`, Bandit | #3 | FIX #3 (PBKDF2) |
| Hardcoded secret, debug=True | Semgrep `hardcoded-secret-default`, `flask-debug-true` | #4 | FIX #4/#5 (ENV, debug off, заголовки) |
| Вразливі залежності (`flask 3.0.3`, PYSEC-2026-2151) | pip-audit | #5 | FIX — оновлення до 3.1.3 |
| Відсутність анти-CSRF токена | огляд форм, ZAP (passive) | #6 | FIX #7 (токен у сесії) |
