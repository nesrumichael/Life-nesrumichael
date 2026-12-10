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

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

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

async function initDb() {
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

  const seedHash = await bcrypt.hash("Nesru@2026", 10);
  await pool.query(
    `INSERT INTO users (id, name, email, phone, password_hash)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (email) DO NOTHING`,
    ["u_nesru_1", "Nesru", "nesrumichael@gmail.com", "+251923502787", seedHash]
  );
}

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

    const { rows } = await pool.query(
      `SELECT id, name, email, phone, password_hash, created_at
       FROM users
       WHERE LOWER(email) = LOWER($1) OR phone = $1
       LIMIT 1`,
      [lookup]
    );
    const user = rows[0];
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
  const { rows } = await pool.query(
    "UPDATE posts SET likes = likes + 1 WHERE id = $1 RETURNING *",
    [req.params.id]
  );
  if (!rows.length) return res.status(404).json({ error: "Not found" });
  res.json(rows[0]);
});

const PORT = process.env.PORT || 4000;
initDb().then(() => {
  app.listen(PORT, () => console.log(`Nesru API + Bearer Auth running on port ${PORT}`));
});
