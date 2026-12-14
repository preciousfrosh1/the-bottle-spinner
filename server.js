const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "10kb" }));

const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;

if (!DATABASE_URL || !JWT_SECRET) {
  console.error("Required environment variables are missing.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : false
});

async function initializeDatabase() {
  await pool.query(`
    ALTER TABLE players
    ADD COLUMN IF NOT EXISTS email VARCHAR(254);

    ALTER TABLE players
    ADD COLUMN IF NOT EXISTS password_hash TEXT;

    CREATE UNIQUE INDEX IF NOT EXISTS players_email_unique
    ON players (LOWER(email))
    WHERE email IS NOT NULL;

    CREATE TABLE IF NOT EXISTS game_rounds (
      id BIGSERIAL PRIMARY KEY,
      player_id BIGINT REFERENCES players(id),
      selected_option VARCHAR(10) NOT NULL,
      result VARCHAR(10) NOT NULL,
      stake BIGINT NOT NULL,
      outcome VARCHAR(10) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  console.log("Database initialized.");
}

function createToken(player) {
  return jwt.sign(
    { playerId: player.id },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({
      error: "Please log in."
    });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: "Your login session is invalid or expired."
    });
  }
}

app.get("/", (req, res) => {
  res.json({
    name: "THE BOTTLE SPINNER API",
    status: "running"
  });
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT NOW()");
    res.json({
      status: "healthy",
      database: "connected"
    });
  } catch (error) {
    console.error("Health check failed:", error.message);
    res.status(503).json({
      status: "unavailable",
      database: "disconnected"
    });
  }
});

// Register a new player
app.post("/api/register", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254) {
      return res.status(400).json({
        error: "Enter a valid email address."
      });
    }

    if (password.length < 12 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be between 12 and 128 characters."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO players (email, password_hash, demo_balance)
       VALUES ($1, $2, 1000)
       ON CONFLICT DO NOTHING
       RETURNING id, email, demo_balance`,
      [email, passwordHash]
    );

    if (result.rowCount === 0) {
      return res.status(409).json({
        error: "An account with this email already exists."
      });
    }

    const player = result.rows[0];

    res.status(201).json({
      message: "Account created successfully.",
      token: createToken(player),
      player: {
        id: player.id,
        email: player.email,
        demoBalance: player.demo_balance
      }
    });

  } catch (error) {
    console.error("Registration error:", error.message);
    res.status(500).json({
      error: "Unable to create your account."
    });
  }
});

// Log in
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    const result = await pool.query(
      `SELECT id, email, password_hash, demo_balance
       FROM players
       WHERE LOWER(email) = $1`,
      [email]
    );

    if (result.rowCount === 0) {
      return res.status(401).json({
        error: "Invalid email or password."
      });
    }

    const player = result.rows[0];

    const validPassword = await bcrypt.compare(
      password,
      player.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({
        error: "Invalid email or password."
      });
    }

    res.json({
      message: "Login successful.",
      token: createToken(player),
      player: {
        id: player.id,
        email: player.email,
        demoBalance: player.demo_balance
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({
      error: "Unable to log in."
    });
  }
});

// Get the logged-in player's profile
app.get("/api/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, email, demo_balance
       FROM players
       WHERE id = $1`,
      [req.user.playerId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Player not found."
      });
    }

    const player = result.rows[0];

    res.json({
      id: player.id,
      email: player.email,
      demoBalance: player.demo_balance
    });

  } catch (error) {
    console.error("Profile error:", error.message);
    res.status(500).json({
      error: "Unable to load profile."
    });
  }
});

async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Bottle Spinner API running on port ${PORT}`);
    });

  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
}

startServer();
