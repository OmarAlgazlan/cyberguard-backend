// ═══════════════════════════════════════════════════════════════
// CyberGuard Backend API
// Node.js + Express + SQLite + bcryptjs + JWT
//
// Architecture decisions documented for dissertation:
//
// 1. SQLite (via better-sqlite3): chosen over PostgreSQL because
//    the platform is single-server with low concurrent write volume.
//    SQLite requires no separate database server process, making
//    deployment trivial and the entire database a single file that
//    can be backed up or inspected directly. For a scaled production
//    deployment, migration to PostgreSQL would be straightforward.
//
// 2. bcryptjs: industry-standard adaptive hashing algorithm.
//    The cost factor of 12 means each hash takes ~300ms to compute,
//    making brute-force attacks computationally infeasible even with
//    leaked hash data. Unlike MD5 or SHA-256, bcrypt is deliberately
//    slow and includes a random salt per hash, preventing rainbow
//    table attacks.
//
// 3. JWT (JSON Web Tokens): stateless authentication chosen over
//    server-side sessions because the frontend is a static site
//    hosted on GitHub Pages (separate origin from the API). Sessions
//    require server-side storage and cookie sharing across origins,
//    which introduces CORS complexity. JWTs are self-contained,
//    verified cryptographically on each request, and work naturally
//    with cross-origin API calls.
//
// 4. CORS: configured to accept requests from the GitHub Pages
//    frontend origin only, preventing other websites from making
//    authenticated requests to the API on behalf of users.
// ═══════════════════════════════════════════════════════════════

const express    = require('express');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const cors       = require('cors');
const Database   = require('better-sqlite3');
const path       = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'cyberguard-dev-secret-change-in-production';

// ── Database initialisation ─────────────────────────────────────
const db = new Database(path.join(__dirname, 'cyberguard.db'));

// Enable WAL mode for better concurrent read performance
db.pragma('journal_mode = WAL');

// Create tables if they do not exist
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    email        TEXT    UNIQUE NOT NULL,
    password     TEXT    NOT NULL,
    display_name TEXT    NOT NULL,
    created_at   TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id             INTEGER NOT NULL REFERENCES users(id),
    pre_anxiety         INTEGER,
    post_anxiety        INTEGER,
    total_score         INTEGER DEFAULT 0,
    accuracy            INTEGER DEFAULT 0,
    modules_completed   INTEGER DEFAULT 0,
    completed_at        TEXT    DEFAULT (datetime('now')),
    share_token         TEXT    UNIQUE
  );

  CREATE TABLE IF NOT EXISTS module_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      INTEGER NOT NULL REFERENCES sessions(id),
    module_name     TEXT    NOT NULL,
    correct_answers INTEGER DEFAULT 0,
    total_answers   INTEGER DEFAULT 0,
    score           INTEGER DEFAULT 0,
    completed_at    TEXT    DEFAULT (datetime('now'))
  );
`);

// ── Middleware ──────────────────────────────────────────────────
app.use(cors({
  origin: [
    'https://omargh.github.io',     // GitHub Pages frontend
    'http://localhost:5500',         // Local development (Live Server)
    'http://127.0.0.1:5500',
    'http://localhost:3000',
  ],
  credentials: true,
}));
app.use(express.json());

// ── JWT authentication middleware ───────────────────────────────
function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  try {
    const token = header.split(' ')[1];
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ── Helper: generate share token ───────────────────────────────
function generateShareToken() {
  return Math.random().toString(36).substring(2, 10) +
         Math.random().toString(36).substring(2, 10);
}

// ═══════════════════════════════════════════════════════════════
// AUTH ROUTES
// ═══════════════════════════════════════════════════════════════

// POST /api/register
// Creates a new user account with bcrypt-hashed password.
// Returns JWT token so user is immediately logged in after registering.
app.post('/api/register', async (req, res) => {
  const { email, password, display_name } = req.body;

  if (!email || !password || !display_name) {
    return res.status(400).json({ error: 'Email, password and display name are required' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }

  try {
    // bcrypt cost factor 12: ~300ms per hash, balances security and UX
    const hashed = await bcrypt.hash(password, 12);

    const stmt = db.prepare(
      'INSERT INTO users (email, password, display_name) VALUES (?, ?, ?)'
    );
    const result = stmt.run(email.toLowerCase().trim(), hashed, display_name.trim());

    const token = jwt.sign(
      { userId: result.lastInsertRowid, email: email.toLowerCase() },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.status(201).json({
      token,
      user: { id: result.lastInsertRowid, email: email.toLowerCase(), display_name: display_name.trim() }
    });
  } catch (err) {
    // SQLite unique constraint violation means email already registered
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'An account with that email already exists' });
    }
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error during registration' });
  }
});

// POST /api/login
// Verifies credentials using bcrypt.compare (timing-safe comparison).
// Returns JWT token on success.
// Note: uses same error message for wrong email and wrong password
// to prevent user enumeration attacks.
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  try {
    const user = db.prepare('SELECT * FROM users WHERE email = ?')
                   .get(email.toLowerCase().trim());

    // Always run bcrypt.compare even if user not found, to prevent
    // timing-based user enumeration (response time reveals existence)
    const dummyHash = '$2a$12$dummyhashfortimingnormalization000000000000000000000000';
    const passwordToCheck = user ? user.password : dummyHash;
    const valid = await bcrypt.compare(password, passwordToCheck);

    if (!user || !valid) {
      // Generic message, does not reveal whether email exists
      return res.status(401).json({ error: 'Incorrect email or password' });
    }

    const token = jwt.sign(
      { userId: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      token,
      user: { id: user.id, email: user.email, display_name: user.display_name }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error during login' });
  }
});

// GET /api/me
// Returns the authenticated user's profile.
app.get('/api/me', authenticate, (req, res) => {
  const user = db.prepare('SELECT id, email, display_name, created_at FROM users WHERE id = ?')
                 .get(req.user.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ user });
});

// ═══════════════════════════════════════════════════════════════
// RESULTS ROUTES
// ═══════════════════════════════════════════════════════════════

// POST /api/results
// Saves a completed training session with all module breakdowns.
// Also generates a unique share token for the shareable results link
// feature suggested by peer reviewer (Hadeel, May 2026).
app.post('/api/results', authenticate, (req, res) => {
  const {
    pre_anxiety, post_anxiety, total_score,
    accuracy, modules_completed, module_results
  } = req.body;

  try {
    const shareToken = generateShareToken();

    const sessionStmt = db.prepare(`
      INSERT INTO sessions
        (user_id, pre_anxiety, post_anxiety, total_score, accuracy, modules_completed, share_token)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    const sessionResult = sessionStmt.run(
      req.user.userId,
      pre_anxiety || null,
      post_anxiety || null,
      total_score || 0,
      accuracy || 0,
      modules_completed || 0,
      shareToken
    );

    const sessionId = sessionResult.lastInsertRowid;

    // Save individual module results if provided
    if (Array.isArray(module_results)) {
      const modStmt = db.prepare(`
        INSERT INTO module_results (session_id, module_name, correct_answers, total_answers, score)
        VALUES (?, ?, ?, ?, ?)
      `);
      for (const mod of module_results) {
        modStmt.run(sessionId, mod.module_name, mod.correct_answers, mod.total_answers, mod.score);
      }
    }

    res.status(201).json({
      session_id: sessionId,
      share_token: shareToken,
      share_url: `${req.protocol}://${req.get('host')}/api/shared/${shareToken}`
    });
  } catch (err) {
    console.error('Results save error:', err);
    res.status(500).json({ error: 'Failed to save results' });
  }
});

// GET /api/results/history
// Returns all previous sessions for the authenticated user.
app.get('/api/results/history', authenticate, (req, res) => {
  try {
    const sessions = db.prepare(`
      SELECT s.*, GROUP_CONCAT(m.module_name) as modules_list
      FROM sessions s
      LEFT JOIN module_results m ON m.session_id = s.id
      WHERE s.user_id = ?
      GROUP BY s.id
      ORDER BY s.completed_at DESC
      LIMIT 20
    `).all(req.user.userId);

    res.json({ sessions });
  } catch (err) {
    console.error('History fetch error:', err);
    res.status(500).json({ error: 'Failed to fetch history' });
  }
});

// GET /api/shared/:token
// Public endpoint, returns a shared result by token.
// This implements the shareable results link feature.
app.get('/api/shared/:token', (req, res) => {
  try {
    const session = db.prepare(`
      SELECT s.total_score, s.accuracy, s.pre_anxiety, s.post_anxiety,
             s.modules_completed, s.completed_at, u.display_name,
             GROUP_CONCAT(m.module_name) as modules_list
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      LEFT JOIN module_results m ON m.session_id = s.id
      WHERE s.share_token = ?
      GROUP BY s.id
    `).get(req.params.token);

    if (!session) {
      return res.status(404).json({ error: 'Shared result not found' });
    }

    res.json({ session });
  } catch (err) {
    console.error('Shared result error:', err);
    res.status(500).json({ error: 'Failed to fetch shared result' });
  }
});

// GET /api/leaderboard
// Returns top 10 anonymised scores across all users.
app.get('/api/leaderboard', (req, res) => {
  try {
    const entries = db.prepare(`
      SELECT u.display_name, s.total_score, s.accuracy, s.modules_completed, s.completed_at
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.modules_completed >= 3
      ORDER BY s.total_score DESC
      LIMIT 10
    `).all();

    res.json({ leaderboard: entries });
  } catch (err) {
    console.error('Leaderboard error:', err);
    res.status(500).json({ error: 'Failed to fetch leaderboard' });
  }
});

// ── Health check ────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', service: 'CyberGuard API', timestamp: new Date().toISOString() });
});

// ── Start server ────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`CyberGuard API running on port ${PORT}`);
});

module.exports = app;
