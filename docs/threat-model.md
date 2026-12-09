# Модель загроз (STRIDE)

Проєкт: SDLC Security Demo. Метод: STRIDE на рівні потоків даних застосунку.

## Контекст і діаграма потоків (текстовий опис)
```
[Браузер] --HTTP--> [Flask-застосунок] --SQL--> [SQLite demo.sqlite3]
   недовірена зона        межа довіри            сховище даних
```
Точки входу: `/` , `/login` (POST), `/search?q=`, `/echo?msg=`, `/profile`.
Активи: облікові дані користувачів, сесійні cookie, вміст БД, секретний ключ застосунку.

## STRIDE-матриця
| Категорія STRIDE | Загроза в застосунку | Відповідна властивість |
|---|---|---|
| **S**poofing (підробка) | Вхід під чужим акаунтом; підробка сесійної cookie без прапорів | Автентифікація |
| **T**ampering (підміна) | SQL-ін'єкція для зміни/читання даних БД | Цілісність |
| **R**epudiation (заперечення) | Немає журналу входів — дії неможливо приписати | Простежуваність |
| **I**nformation Disclosure (витік) | XSS для крадіжки cookie; витік секретів і трас стеку (debug) | Конфіденційність |
| **D**enial of Service (відмова) | Важкі зловмисні запити до `/search` | Доступність |
| **E**levation of Privilege (підвищення прав) | Обхід автентифікації через SQLi у формі входу | Авторизація |

## Три сценарії атак і способи виявлення

### Сценарій 1 — SQL-ін'єкція у `/search` (STRIDE: Tampering/EoP, OWASP A03)
- **Вектор:** параметр `q` підставляється у SQLف-рядком: `... WHERE title LIKE '%{q}%'`. Корисне навантаження `x' UNION SELECT id,username,password FROM users--` повертає паролі користувачів.
- **Виявлення:** передусім SAST — власне правило Semgrep `python-fstring-sql` (ERROR, CWE-89) і Bandit `B608`; DAST (ZAP) непрямо сигналізує через розкриття помилок/трас стеку на `/search`. Це ілюструє взаємодоповнюваність SAST і DAST: ін'єкцію в коді надійніше ловить статичний аналіз.
- **Пом'якшення:** параметризовані запити з `?` (реалізовано — FIX #1).

### Сценарій 2 — Відображений XSS у `/echo` (STRIDE: Information Disclosure, OWASP A03)
- **Вектор:** параметр `msg` повертається у відповіді як HTML без екранування; `?msg=<script>document.location='…'+document.cookie</script>` краде сесію.
- **Виявлення:** DAST (ZAP — Cross Site Scripting), власне правило Semgrep `flask-unescaped-html-response`, браузерна перевірка.
- **Пом'якшення:** екранування виводу (`markupsafe.escape`), CSP (реалізовано — FIX #2, FIX #4).

### Сценарій 3 — Слабка автентифікація `/login` (STRIDE: Spoofing, OWASP A07)
- **Вектор:** паролі зберігаються відкритим текстом (видно при витоку БД); немає обмеження спроб, тож можливий перебір за словником.
- **Виявлення:** SAST (перегляд `db.py`), чекліст пентесту, аналіз журналу невдалих входів.
- **Пом'якшення:** хешування PBKDF2 із сіллю, журналювання спроб, захищені cookie (реалізовано — FIX #3, FIX #6).

### Сценарій 4 (додатковий) — CSRF на формі `/login` (STRIDE: Spoofing/Tampering, OWASP A01)
- **Вектор:** форма входу не має анти-CSRF токена; зловмисний сайт може надіслати POST від імені користувача (ZAP: *Absence of Anti-CSRF Tokens*, Medium).
- **Виявлення:** DAST (ZAP пасивний сканер), ручний огляд форм.
- **Пом'якшення:** анти-CSRF токен у сесії, перевірка `hmac.compare_digest` на кожен POST (реалізовано — FIX #7).

## Виявлені ризики / знахідки (за результатами SAST і DAST)
- [x] **R1 SQLi:** підтверджено Semgrep (`python-fstring-sql`, ERROR) і Bandit (`B608`); ZAP — непрямо через розкриття помилок. Виправлено — Issue #1.
- [x] **R2 XSS:** підтверджено ZAP (Cross Site Scripting Reflected, High) і Semgrep (`flask-unescaped-html-response`). Виправлено — Issue #2.
- [x] **R3 Weak auth:** підтверджено оглядом коду (паролі у відкритому вигляді в `db.py`). Виправлено — Issue #3.
- [x] **R5 Misconfiguration:** ZAP (відсутні CSP, X-Content-Type-Options, X-Frame-Options; витік версії у банері `Server`); Semgrep (`flask-debug-true`, `hardcoded-secret-default`). Виправлено — Issue #4.
- [x] **R4 Vulnerable deps:** pip-audit виявив `flask 3.0.3` (PYSEC-2026-2151). Оновлено до 3.1.3 — Issue #5.
- [x] **R6 CSRF:** ZAP (*Absence of Anti-CSRF Tokens*, Medium). Виправлено — Issue #6.
