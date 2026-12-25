# SecureLoop Demo — Vulnerable Application

> ⚠️ **WARNING**: This application contains **intentional security vulnerabilities** for demonstration purposes. **DO NOT deploy to production.**

## Purpose

This Express.js app serves as the test target for SecureLoop's agent pipeline. It contains real, reproducible vulnerabilities that GitLab's scanners are expected to detect, which starts the SecureLoop flow.

## Vulnerabilities

| # | Type | CWE | Location | Exploit Example |
|---|------|-----|----------|----------------|
| 1 | SQL Injection | CWE-89 | `GET /users` in `app.js` | `/users?id=' OR '1'='1` |
| 2 | Cross-Site Scripting (XSS) | CWE-79 | `GET /search` in `app.js` | `/search?q=<script>alert(1)</script>` |
| 3 | Prototype Pollution | CVE-2020-8203 | `POST /config`, `lodash@4.17.11` | POST `/config` with `{"__proto__.isAdmin":true}` |

## Setup

```bash
cd demo/vulnerable_app
npm install
node app.js
# App runs on http://localhost:3000
```

## Triggering SecureLoop

1. Push this app to a GitLab project with SAST enabled
2. The SAST scanner should detect the SQL injection and XSS vulnerabilities
3. The dependency scanner should flag `lodash@4.17.11`
4. SecureLoop's flow is set up to start on each finding (not yet tested on a live GitLab project)
