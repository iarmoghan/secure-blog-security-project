// server.js (secure version)
const express = require('express');
const session = require('express-session');
const path = require('path');
const helmet = require('helmet');
const csrf = require('csurf');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

// --- Simple security logging helper ---
function logSecurityEvent(message) {
  const line = `[${new Date().toISOString()}] ${message}\n`;
  const logPath = path.join(__dirname, 'security.log');
  fs.appendFile(logPath, line, err => {
    if (err) {
      console.error('Failed to write security log:', err.message);
    }
  });
  console.log(line.trim());
}

// View engine
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Security headers
app.use(helmet());

// Body parsing + static files
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

// Session management (improved)
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'dev-secret-change-me',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: false, // set to true in production behind HTTPS
      sameSite: 'lax',
      maxAge: 1000 * 60 * 60, // 1 hour
    },
  })
);

// CSRF protection
const csrfProtection = csrf();
app.use(csrfProtection);

// Globals for views
app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  res.locals.csrfToken = req.csrfToken();
  next();
});

// Auth middlewares
function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login');
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin') {
    logSecurityEvent(
      `Unauthorized admin access attempt by ${
        req.session.user ? req.session.user.username : 'anonymous'
      }`
    );
    return res.status(403).send('Forbidden');
  }
  next();
}

// --- Routes ---

// Home: list posts (using parameterised query)
app.get('/', (req, res) => {
  const sql = `
    SELECT posts.*, users.username
    FROM posts
    JOIN users ON posts.user_id = users.id
    ORDER BY posts.created_at DESC
  `;
  db.all(sql, [], (err, rows) => {
    if (err) {
      logSecurityEvent(`DB error on GET / : ${err.message}`);
      return res.status(500).send('An internal error occurred');
    }
    res.render('index', { posts: rows });
  });
});

// Register
app.get('/register', (req, res) => {
  res.render('register', { error: null });
});

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 6) {
    return res.render('register', {
      error: 'Invalid username or password (min 6 chars)',
    });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    const sql =
      'INSERT INTO users(username, password, role) VALUES(?, ?, ?)';
    db.run(sql, [username, hashed, 'user'], function (err) {
      if (err) {
        logSecurityEvent(
          `Registration DB error for ${username}: ${err.message}`
        );
        return res
          .status(500)
          .send('An internal error occurred during registration');
      }
      logSecurityEvent(`New user registered: ${username}`);
      res.redirect('/login');
    });
  } catch (err) {
    logSecurityEvent(`Registration error for ${username}: ${err.message}`);
    return res
      .status(500)
      .send('An internal error occurred during registration');
  }
});

// Login
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const sql = 'SELECT * FROM users WHERE username = ?';

  db.get(sql, [username], async (err, user) => {
    if (err) {
      logSecurityEvent(`DB error on login for ${username}: ${err.message}`);
      return res.status(500).send('An internal error occurred during login');
    }
    if (!user) {
      logSecurityEvent(`Failed login (no such user) for ${username}`);
      return res.render('login', { error: 'Invalid credentials' });
    }

    try {
      const match = await bcrypt.compare(password, user.password);
      if (!match) {
        logSecurityEvent(`Failed login (bad password) for ${username}`);
        return res.render('login', { error: 'Invalid credentials' });
      }
    } catch (compareErr) {
      logSecurityEvent(
        `Error comparing password for ${username}: ${compareErr.message}`
      );
      return res.status(500).send('An internal error occurred during login');
    }

    req.session.user = {
      id: user.id,
      username: user.username,
      role: user.role,
    };
    logSecurityEvent(`Successful login for ${username}`);
    res.redirect('/');
  });
});

// Logout
app.get('/logout', (req, res) => {
  const username = req.session.user ? req.session.user.username : 'unknown';
  req.session.destroy(() => {
    logSecurityEvent(`User logged out: ${username}`);
    res.redirect('/');
  });
});

// New Post
app.get('/post/new', requireLogin, (req, res) => {
  res.render('new-post', { error: null });
});

app.post('/post/new', requireLogin, (req, res) => {
  const { title, content } = req.body;
  if (!title || !content) {
    return res.render('new-post', { error: 'Title and content are required' });
  }
  const userId = req.session.user.id;
  const sql =
    'INSERT INTO posts(user_id, title, content, created_at) VALUES(?, ?, ?, datetime("now"))';

  db.run(sql, [userId, title, content], function (err) {
    if (err) {
      logSecurityEvent(
        `DB error creating post for user ${userId}: ${err.message}`
      );
      return res.status(500).send('An internal error occurred creating post');
    }
    logSecurityEvent(
      `User ${req.session.user.username} created post id ${this.lastID}`
    );
    res.redirect('/');
  });
});

// Edit Post (GET)
app.get('/post/:id/edit', requireLogin, (req, res) => {
  const postId = req.params.id;
  const sql = 'SELECT * FROM posts WHERE id = ?';

  db.get(sql, [postId], (err, post) => {
    if (err) {
      logSecurityEvent(
        `DB error fetching post ${postId} for edit: ${err.message}`
      );
      return res.status(500).send('An internal error occurred');
    }
    if (!post || post.user_id !== req.session.user.id) {
      logSecurityEvent(
        `Unauthorized edit attempt by ${
          req.session.user.username
        } on post ${postId}`
      );
      return res.status(403).send('Forbidden');
    }
    res.render('edit-post', { post, error: null });
  });
});

// Edit Post (POST)
app.post('/post/:id/edit', requireLogin, (req, res) => {
  const postId = req.params.id;
  const { title, content } = req.body;
  const userId = req.session.user.id;

  if (!title || !content) {
    return res.render('edit-post', {
      post: { id: postId, title, content },
      error: 'Title and content are required',
    });
  }

  // Make sure the post belongs to the current user
  const selectSql = 'SELECT * FROM posts WHERE id = ?';
  db.get(selectSql, [postId], (err, post) => {
    if (err) {
      logSecurityEvent(
        `DB error checking ownership for post ${postId}: ${err.message}`
      );
      return res.status(500).send('An internal error occurred');
    }
    if (!post || post.user_id !== userId) {
      logSecurityEvent(
        `Unauthorized edit attempt by ${
          req.session.user.username
        } on post ${postId}`
      );
      return res.status(403).send('Forbidden');
    }

    const updateSql =
      'UPDATE posts SET title = ?, content = ? WHERE id = ? AND user_id = ?';
    db.run(updateSql, [title, content, postId, userId], function (err2) {
      if (err2) {
        logSecurityEvent(
          `DB error updating post ${postId} by user ${userId}: ${err2.message}`
        );
        return res.status(500).send('An internal error occurred');
      }
      res.redirect('/');
    });
  });
});

// Admin users (secure: only admin, no passwords)
app.get('/admin/users', requireLogin, requireAdmin, (req, res) => {
  const sql = 'SELECT id, username, role FROM users ORDER BY id';
  db.all(sql, [], (err, rows) => {
    if (err) {
      logSecurityEvent(`DB error in /admin/users: ${err.message}`);
      return res.status(500).send('An internal error occurred');
    }
    res.render('admin-users', { users: rows });
  });
});

// Search (secure: parameterised + safe display)
app.get('/search', (req, res) => {
  const query = req.query.q || '';
  const like = `%${query}%`;

  const sql = `
    SELECT posts.*, users.username
    FROM posts
    JOIN users ON posts.user_id = users.id
    WHERE posts.title LIKE ?
    ORDER BY posts.created_at DESC
  `;

  db.all(sql, [like], (err, rows) => {
    if (err) {
      logSecurityEvent(`DB error in /search: ${err.message}`);
      return res.status(500).send('An internal error occurred');
    }
    res.render('search', { posts: rows, query });
  });
});

// CSRF error handler
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    logSecurityEvent(`CSRF validation failed for ${req.method} ${req.url}`);
    return res.status(403).send('Invalid CSRF token');
  }
  next(err);
});

// General error handler
app.use((err, req, res, next) => {
  logSecurityEvent(`Unexpected error: ${err.message}`);
  res.status(500).send('An internal error occurred');
});

// Start server
app.listen(PORT, () => {
  console.log(`Secure app running on http://localhost:${PORT}`);
  logSecurityEvent(`Server started on port ${PORT}`);
});
