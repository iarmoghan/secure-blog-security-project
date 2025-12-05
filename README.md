# Secure / Insecure Blog Application (Security Project)

This repository contains a small Node.js / Express blog application used to demonstrate insecure and secure coding practices.

## Technologies

- Node.js, Express, EJS
- SQLite
- express-session
- bcryptjs
- helmet
- csurf

## Branches

- `insecure` – intentionally vulnerable version:
  - SQL Injection
  - Stored / Reflected / DOM-based XSS
  - Sensitive Data Exposure (plaintext passwords, verbose errors)
- `secure` – hardened version:
  - Parameterised queries (no SQL injection)
  - Escaped output & safe DOM (XSS mitigations)
  - Password hashing (bcrypt) and no password display
  - CSRF protection with `csurf`
  - Security headers via `helmet`
  - Basic logging of auth and access events

## How to run (both branches)

```bash
# Install dependencies
npm install

# Insecure version
git checkout insecure
npm run dev

# Secure version
git checkout secure
npm run dev

The application will run on: http://localhost:3000

Then:

```bash
git add README.md
git commit -m "Add README with branch and run instructions"
git push
