const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.use(cors({
  origin: "*",
  allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "nesru_secret_change_in_prod";
const hasDatabaseUrl = Boolean(process.env.DATABASE_URL);

const pool = hasDatabaseUrl
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
    })
  : null;

const memoryStore = {
  users: [],
  posts: []
};

async function initDb() {
  const seedHash = await bcrypt.hash("Nesru@2026", 10);
  const seedUser = {
    id: "u_nesru_1",
    name: "Nesru",
    email: "nesrumichael@gmail.com",
    phone: "+251923502787",
    password_hash: seedHash,
    created_at: new Date().toISOString()
  };

  if (!pool) {
    memoryStore.users.push(seedUser);
    memoryStore.posts.unshift({
      id: "p_seed_1",
      user_id: seedUser.id,
      author: seedUser.name,
      contact: `${seedUser.email} • ${seedUser.phone}`,
      topic: "Teknooloojii",
      text: "Nesru Social backend itti fufinsaan (health + fallback) hojjechaa jira.",
      likes: 1,
      created_at: new Date().toISOString()
    });
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS posts (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      author TEXT NOT NULL,
      contact TEXT NOT NULL,
      topic TEXT NOT NULL,
      text TEXT NOT NULL,
      likes INTEGER DEFAULT 0,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(
    `INSERT INTO users (id, name, email, phone, password_hash)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (email) DO NOTHING`,
    [seedUser.id, seedUser.name, seedUser.email, seedUser.phone, seedHash]
  );
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  if (!authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing or invalid Authorization Bearer token" });
  }
  const token = authHeader.slice(7).trim();
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired Bearer token" });
  }
}

app.get("/health", async (req, res) => {
  try {
    if (pool) {
      await pool.query("SELECT 1");
      return res.json({ status: "ok", mode: "postgres", uptimeSec: Math.floor(process.uptime()) });
    }
    return res.json({ status: "ok", mode: "memory-fallback", uptimeSec: Math.floor(process.uptime()) });
  } catch (err) {
    return res.status(500).json({ status: "error", error: err.message });
  }
});

app.get("/api/v1/health", async (req, res) => {
  return res.redirect(307, "/health");
});

app.post("/api/v1/auth/signup", async (req, res) => {
  try {
    const { name, email, phone, password } = req.body;
    if (!email || !phone || !password) {
      return res.status(400).json({ error: "Email, phone, and password are required" });
    }
    const normEmail = String(email).trim().toLowerCase();
    const normPhone = String(phone).trim();
    const hash = await bcrypt.hash(String(password), 10);
    const id = "u_" + Date.now();
    const displayName = (name && String(name).trim()) || "Nesru";

    if (!pool) {
      const exists = memoryStore.users.find(u => u.email === normEmail || u.phone === normPhone);
      if (exists) return res.status(409).json({ error: "User with this email or phone already exists" });
      const user = { id, name: displayName, email: normEmail, phone: normPhone, password_hash: hash, created_at: new Date().toISOString() };
      memoryStore.users.push(user);
      const token = jwt.sign({ sub: user.id, name: user.name, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: "7d" });
      return res.status(201).json({ user: { id: user.id, name: user.name, email: user.email, phone: user.phone }, token });
    }

    const { rows } = await pool.query(
      `INSERT INTO users (id, name, email, phone, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, name, email, phone, created_at`,
      [id, displayName, normEmail, normPhone, hash]
    );
    const user = rows[0];
    const token = jwt.sign(
      { sub: user.id, name: user.name, email: user.email, phone: user.phone },
      JWT_SECRET,
      { expiresIn: "7d" }
    );
    res.status(201).json({ user, token });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(409).json({ error: "User with this email or phone already exists" });
    }
    res.status(500).json({ error: "Signup failed" });
  }
});

app.post("/api/v1/auth/login", async (req, res) => {
  try {
    const { identifier, email, phone, password } = req.body;
    const lookup = String(identifier || email || phone || "").trim();
    if (!lookup || !password) {
      return res.status(400).json({ error: "Email/phone and password are required" });
    }

    let user = null;
    if (!pool) {
      user = memoryStore.users.find(u => u.email.toLowerCase() === lookup.toLowerCase() || u.phone === lookup) || null;
    } else {
      const { rows } = await pool.query(
        `SELECT id, name, email, phone, password_hash, created_at
         FROM users
         WHERE LOWER(email) = LOWER($1) OR phone = $1
         LIMIT 1`,
        [lookup]
      );
      user = rows[0] || null;
    }

    if (!user) return res.status(401).json({ error: "Invalid credentials" });
    const valid = await bcrypt.compare(String(password), user.password_hash);
    if (!valid) return res.status(401).json({ error: "Invalid credentials" });

    const token = jwt.sign(
      { sub: user.id, name: user.name, email: user.email, phone: user.phone },
      JWT_SECRET,
      { expiresIn: "7d" }
    );
    res.json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        created_at: user.created_at
      },
      token
    });
  } catch (err) {
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/v1/posts", async (req, res) => {
  if (!pool) {
    return res.json(memoryStore.posts.map(r => ({
      id: r.id,
      userId: r.user_id,
      author: r.author,
      contact: r.contact,
      topic: r.topic,
      text: r.text,
      likes: r.likes,
      createdAt: r.created_at
    })));
  }
  const { rows } = await pool.query("SELECT * FROM posts ORDER BY created_at DESC");
  res.json(rows.map(r => ({
    id: r.id,
    userId: r.user_id,
    author: r.author,
    contact: r.contact,
    topic: r.topic,
    text: r.text,
    likes: r.likes,
    createdAt: r.created_at
  })));
});

app.post("/api/v1/posts", requireAuth, async (req, res) => {
  const { text, topic } = req.body;
  if (!text) return res.status(400).json({ error: "Text is required" });

  const id = "p_" + Date.now();
  const author = req.user.name || "Nesru";
  const contact = `${req.user.email || "nesrumichael@gmail.com"} • ${req.user.phone || "+251923502787"}`;
  const createdAt = new Date().toISOString();

  if (!pool) {
    const post = { id, user_id: req.user.sub, author, contact, topic: topic || "Hawaasa", text, likes: 0, created_at: createdAt };
    memoryStore.posts.unshift(post);
    return res.status(201).json({
      id: post.id,
      userId: post.user_id,
      author: post.author,
      contact: post.contact,
      topic: post.topic,
      text: post.text,
      likes: post.likes,
      createdAt: post.created_at
    });
  }

  const { rows } = await pool.query(
    `INSERT INTO posts (id, user_id, author, contact, topic, text, likes)
     VALUES ($1, $2, $3, $4, $5, $6, 0) RETURNING *`,
    [id, req.user.sub, author, contact, topic || "Hawaasa", text]
  );
  const r = rows[0];
  res.status(201).json({
    id: r.id,
    userId: r.user_id,
    author: r.author,
    contact: r.contact,
    topic: r.topic,
    text: r.text,
    likes: r.likes,
    createdAt: r.created_at
  });
});

app.post("/api/v1/posts/:id/like", requireAuth, async (req, res) => {
  if (!pool) {
    const p = memoryStore.posts.find(item => item.id === req.params.id);
    if (!p) return res.status(404).json({ error: "Not found" });
    p.likes += 1;
    return res.json(p);
  }
  const { rows } = await pool.query(
    "UPDATE posts SET likes = likes + 1 WHERE id = $1 RETURNING *",
    [req.params.id]
  );
  if (!rows.length) return res.status(404).json({ error: "Not found" });
  res.json(rows[0]);
});

process.on("unhandledRejection", err => console.error("Unhandled rejection:", err));
process.on("uncaughtException", err => console.error("Uncaught exception:", err));

const PORT = process.env.PORT || 4000;
initDb().then(() => {
  app.listen(PORT, () => console.log(`Nesru persistent API running on port ${PORT}`));
});
