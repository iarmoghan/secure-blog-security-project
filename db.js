// db.js (secure version)
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcryptjs');

const dbPath = path.join(__dirname, 'database.sqlite3');
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user'
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  // Secure default admin with hashed password
  db.get("SELECT * FROM users WHERE username = 'admin'", (err, row) => {
    if (err) {
      console.error('Error checking for default admin:', err.message);
      return;
    }
    if (!row) {
      const hashed = bcrypt.hashSync('admin', 10);
      db.run(
        'INSERT INTO users(username, password, role) VALUES(?, ?, ?)',
        ['admin', hashed, 'admin'],
        err2 => {
          if (err2) {
            console.error('Error creating default admin:', err2.message);
          } else {
            console.log('Created secure default admin user: admin / admin');
          }
        }
      );
    }
  });
});

module.exports = db;
