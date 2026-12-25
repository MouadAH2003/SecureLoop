/**
 * SecureLoop Demo — Intentionally Vulnerable Express.js App
 *
 * ⚠️  WARNING: This application contains INTENTIONAL security vulnerabilities
 *     for demonstration purposes. DO NOT deploy to production.
 *
 * Vulnerabilities included:
 *   1. SQL Injection (CWE-89) — User input directly interpolated into SQL query
 *   2. Cross-Site Scripting / XSS (CWE-79) — User input rendered without escaping
 *   3. Vulnerable Dependency — lodash@4.17.11 (CVE-2020-8203, prototype pollution)
 */

const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const _ = require('lodash');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// ──────────────────────────────────────────────
// Middleware
// ──────────────────────────────────────────────

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ──────────────────────────────────────────────
// Database Setup (in-memory SQLite)
// ──────────────────────────────────────────────

const db = new sqlite3.Database(':memory:');

db.serialize(() => {
    db.run(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      email TEXT NOT NULL,
      role TEXT DEFAULT 'user'
    )
  `);

    db.run(`
    CREATE TABLE products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      price REAL NOT NULL,
      description TEXT
    )
  `);

    // Seed data
    const users = [
        ['alice', 'alice@example.com', 'admin'],
        ['bob', 'bob@example.com', 'user'],
        ['charlie', 'charlie@example.com', 'user'],
    ];
    users.forEach(([username, email, role]) => {
        db.run('INSERT INTO users (username, email, role) VALUES (?, ?, ?)', [username, email, role]);
    });

    const products = [
        ['Widget A', 29.99, 'A fantastic widget'],
        ['Gadget B', 49.99, 'An amazing gadget'],
        ['Doohickey C', 9.99, 'A simple doohickey'],
    ];
    products.forEach(([name, price, description]) => {
        db.run('INSERT INTO products (name, price, description) VALUES (?, ?, ?)', [name, price, description]);
    });
});

// ──────────────────────────────────────────────
// Routes
// ──────────────────────────────────────────────

// Home page
app.get('/', (req, res) => {
    res.send(`
    <html>
      <head><title>SecureLoop Demo App</title></head>
      <body>
        <h1>🔒 SecureLoop Demo App</h1>
        <p>This app has intentional vulnerabilities for testing SecureLoop.</p>
        <ul>
          <li><a href="/users?id=1">Get User (SQL Injection Demo)</a></li>
          <li><a href="/search?q=test">Search (XSS Demo)</a></li>
          <li><a href="/products">Products</a></li>
        </ul>
      </body>
    </html>
  `);
});

// ──────────────────────────────────────────────
// VULNERABILITY 1: SQL Injection (CWE-89)
// ──────────────────────────────────────────────
// The user-supplied 'id' parameter is directly interpolated into the SQL query
// string without parameterization. An attacker can inject arbitrary SQL
// by manipulating the 'id' query parameter.
//
// Example exploit: /users?id=' OR '1'='1
// This returns a user although no valid id was given.
//
// SAFE FIX: Use parameterized queries: db.get("SELECT * FROM users WHERE id = ?", [id], ...)

app.get('/users', (req, res) => {
    const userId = req.query.id;

    // ⚠️ VULNERABLE: Direct string interpolation in SQL query
    const query = "SELECT * FROM users WHERE id = '" + userId + "'";

    db.get(query, (err, row) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        if (!row) {
            return res.status(404).json({ error: 'User not found' });
        }
        res.json(row);
    });
});

// ──────────────────────────────────────────────
// VULNERABILITY 2: Cross-Site Scripting / XSS (CWE-79)
// ──────────────────────────────────────────────
// The user-supplied 'q' query parameter is reflected directly into the HTML
// response without any output encoding or sanitization.
//
// Example exploit: /search?q=<script>alert('XSS')</script>
// This executes arbitrary JavaScript in the victim's browser.
//
// SAFE FIX: Escape HTML entities before rendering user input.

app.get('/search', (req, res) => {
    const searchQuery = req.query.q || '';

    // ⚠️ VULNERABLE: User input rendered directly in HTML without escaping
    res.send(`
    <html>
      <head><title>Search Results</title></head>
      <body>
        <h1>Search Results</h1>
        <p>You searched for: ${searchQuery}</p>
        <p>No results found.</p>
        <a href="/">Back to home</a>
      </body>
    </html>
  `);
});

// ──────────────────────────────────────────────
// VULNERABILITY 3: Vulnerable Dependency
// ──────────────────────────────────────────────
// lodash@4.17.11 has known prototype pollution vulnerability (CVE-2020-8203).
// An attacker can modify Object.prototype via _.zipObjectDeep or _.set.
//
// Example exploit: POST /config with {"__proto__.polluted": true}
// Every object in the app then has a 'polluted' property.
//
// SAFE FIX: Upgrade lodash to 4.17.21.

app.post('/config', (req, res) => {
    const defaults = { theme: 'light', language: 'en', notifications: true };
    // Keys may be paths, such as "notifications.email"
    const userConfig = _.zipObjectDeep(Object.keys(req.body), Object.values(req.body));

    // ⚠️ VULNERABLE: in lodash@4.17.11, a "__proto__.x" key changes Object.prototype
    const mergedConfig = { ...defaults, ...userConfig };

    res.json({ config: mergedConfig });
});

// Products route (safe — for contrast)
app.get('/products', (req, res) => {
    db.all('SELECT * FROM products', [], (err, rows) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json(rows);
    });
});

// ──────────────────────────────────────────────
// Start Server
// ──────────────────────────────────────────────

app.listen(PORT, () => {
    console.log(`\n🔒 SecureLoop Demo App running on http://localhost:${PORT}`);
    console.log('⚠️  WARNING: This app has intentional vulnerabilities. Do NOT deploy to production.\n');
    console.log('Available endpoints:');
    console.log(`  GET  /users?id=1          — SQL Injection demo`);
    console.log(`  GET  /search?q=test       — XSS demo`);
    console.log(`  POST /config              — Prototype Pollution demo (lodash)`);
    console.log(`  GET  /products            — Safe endpoint (for contrast)\n`);
});

module.exports = app;
