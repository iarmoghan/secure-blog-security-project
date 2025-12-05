// server.js
const express = require('express');
const session = require('express-session');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

// View engine
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Middleware
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(
  session({
    secret: 'not-a-secure-secret', // insecure on purpose
    resave: false,
    saveUninitialized: false,
  })
);

// Make current user available in all views
app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  next();
});

function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login');
  }
  next();
}

// Home: list all posts
app.get('/', (req, res) => {
  const sql = `
    SELECT posts.*, users.username
    FROM posts
    JOIN users ON posts.user_id = users.id
    ORDER BY posts.created_at DESC
  `;
  db.all(sql, (err, rows) => {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    res.render('index', { posts: rows });
  });
});

// Register
app.get('/register', (req, res) => {
  res.render('register');
});

app.post('/register', (req, res) => {
  const { username, password } = req.body;

  // INSECURE: no validation, plain-text password, SQL concatenation
  const sql =
    "INSERT INTO users(username, password, role) VALUES('" +
    username +
    "', '" +
    password +
    "', 'user')";
  db.run(sql, function (err) {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    res.redirect('/login');
  });
});

// Login
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // INSECURE: SQL injection possible here
  const sql =
    "SELECT * FROM users WHERE username = '" +
    username +
    "' AND password = '" +
    password +
    "'";
  db.get(sql, (err, user) => {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    if (!user) {
      return res.render('login', { error: 'Invalid credentials' });
    }

    req.session.user = {
      id: user.id,
      username: user.username,
      role: user.role,
    };

    res.redirect('/');
  });
});

// Logout
app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

// New Post
app.get('/post/new', requireLogin, (req, res) => {
  res.render('new-post');
});

app.post('/post/new', requireLogin, (req, res) => {
  const { title, content } = req.body;
  const userId = req.session.user.id;

  // INSECURE: SQL concatenation, no validation
  const sql =
    "INSERT INTO posts(user_id, title, content, created_at) VALUES(" +
    userId +
    ", '" +
    title +
    "', '" +
    content +
    "', datetime('now'))";
  db.run(sql, function (err) {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    res.redirect('/');
  });
});

// Edit Post
app.get('/post/:id/edit', requireLogin, (req, res) => {
  const postId = req.params.id;

  // INSECURE: SQL concatenation, no ownership check
  const sql = 'SELECT * FROM posts WHERE id = ' + postId;
  db.get(sql, (err, post) => {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    if (!post) {
      return res.status(404).send('Post not found');
    }
    res.render('edit-post', { post });
  });
});

app.post('/post/:id/edit', requireLogin, (req, res) => {
  const postId = req.params.id;
  const { title, content } = req.body;

  // INSECURE: SQL concatenation, no ownership check
  const sql =
    "UPDATE posts SET title = '" +
    title +
    "', content = '" +
    content +
    "' WHERE id = " +
    postId;
  db.run(sql, function (err) {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    res.redirect('/');
  });
});

// Admin users (insecure data exposure)
app.get('/admin/users', requireLogin, (req, res) => {
  // INSECURE: no role check; any logged-in user can see all data
  const sql = 'SELECT * FROM users';
  db.all(sql, (err, rows) => {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    res.render('admin-users', { users: rows });
  });
});

// Search (will be more vulnerable in Step 2)
app.get('/search', (req, res) => {
  const query = req.query.q || '';

  // INSECURE: SQL concatenation + potential reflected XSS
  const sql =
    "SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id WHERE posts.title LIKE '%" +
    query +
    "%' ORDER BY posts.created_at DESC";

  db.all(sql, (err, rows) => {
    if (err) {
      return res.status(500).send('Database error: ' + err.message);
    }
    res.render('search', { posts: rows, query });
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`App running on http://localhost:${PORT}`);
});
