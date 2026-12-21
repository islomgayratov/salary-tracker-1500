# Домашний учёт финансов (Salary Tracker)

Веб-приложение для учёта личных доходов, расходов и аналитики с авторизацией пользователей и хранением данных в **Turso (libSQL)**.

**Демо на Vercel:** https://salary-tracker-1500-alpha.vercel.app

## Страницы
- `index.html` — Главная (баланс, доходы, расходы, норма сбережений)
- `transactions.html` — Транзакции с фильтрами, поиском и сохранёнными видами
- `analytics.html` — Аналитика и графики
- `auth.html` — Вход и регистрация пользователей

## Стек
- Frontend: HTML, CSS, Vanilla JS
- Backend: Node.js (`server.js`, `api/index.js`)
- База данных: Turso (`@libsql/client`) / локальный SQLite
- Хостинг: Vercel
