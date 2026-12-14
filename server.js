const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "20kb" }));

const PORT = process.env.PORT || 3000;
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

// CORS
app.use((req, res, next) => {
  const allowedOrigin = process.env.FRONTEND_ORIGIN || "*";

  res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

// DATABASE INITIALIZATION
async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS players (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE,
      demo_balance BIGINT NOT NULL DEFAULT 1000,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE players
    ALTER COLUMN username DROP NOT NULL
  `);

  await pool.query(`
    ALTER TABLE players
    ADD COLUMN IF NOT EXISTS email VARCHAR(255)
  `);

  await pool.query(`
    ALTER TABLE players
    ADD COLUMN IF NOT EXISTS password_hash TEXT
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS players_email_lower_unique
    ON players (LOWER(email))
    WHERE email IS NOT NULL
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS game_rounds (
      id BIGSERIAL PRIMARY KEY,
      player_id INTEGER REFERENCES players(id),
      choice VARCHAR(10),
      selected_option VARCHAR(10),
      stake BIGINT,
      result VARCHAR(10),
      outcome VARCHAR(10),
      balance_before BIGINT,
      balance_after BIGINT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  // Add missing columns to older game_rounds tables.
  await pool.query(`
    ALTER TABLE game_rounds
      ADD COLUMN IF NOT EXISTS player_id INTEGER REFERENCES players(id),
      ADD COLUMN IF NOT EXISTS choice VARCHAR(10),
      ADD COLUMN IF NOT EXISTS selected_option VARCHAR(10),
      ADD COLUMN IF NOT EXISTS stake BIGINT,
      ADD COLUMN IF NOT EXISTS result VARCHAR(10),
      ADD COLUMN IF NOT EXISTS outcome VARCHAR(10),
      ADD COLUMN IF NOT EXISTS balance_before BIGINT,
      ADD COLUMN IF NOT EXISTS balance_after BIGINT,
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()
  `);

  console.log("Database initialization and migrations completed.");
}

// TOKEN
function createToken(player) {
  return jwt.sign(
    { playerId: player.id },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

// AUTHENTICATION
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
    const decoded = jwt.verify(token, JWT_SECRET);
    req.playerId = decoded.playerId;
    next();
  } catch (error) {
    return res.status(401).json({
      error: "Invalid or expired login."
    });
  }
}

// RESULT CLASSIFICATION
function classifyAngle(angle) {
  if (angle <= 75 || angle >= 285) return "UP";
  if (angle >= 105 && angle <= 255) return "DOWN";
  return "MIDDLE";
}

// API HOME
app.get("/", (req, res) => {
  res.json({
    name: "The Bottle Spinner API",
    status: "running"
  });
});

// HEALTH CHECK
app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      status: "healthy",
      database: "connected"
    });
  } catch (error) {
    console.error("Health error:", error.message);

    res.status(500).json({
      status: "unhealthy",
      database: "disconnected"
    });
  }
});

// REGISTER
app.post("/api/register", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        error: "Enter a valid email address."
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must contain 8 to 128 characters."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO players
       (email, password_hash, demo_balance)
       VALUES ($1, $2, 1000)
       RETURNING id, email, demo_balance`,
      [email, passwordHash]
    );

    const player = result.rows[0];

    res.status(201).json({
      message: "Account created successfully.",
      token: createToken(player),
      player: {
        id: player.id,
        email: player.email,
        balance: Number(player.demo_balance)
      }
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "An account with this email already exists."
      });
    }

    console.error("Registration error:", error.message);

    res.status(500).json({
      error: "Unable to create account."
    });
  }
});

// LOGIN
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

    if (result.rows.length === 0) {
      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    const player = result.rows[0];

    const passwordMatches = await bcrypt.compare(
      password,
      player.password_hash
    );

    if (!passwordMatches) {
      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    res.json({
      message: "Login successful.",
      token: createToken(player),
      player: {
        id: player.id,
        email: player.email,
        balance: Number(player.demo_balance)
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    res.status(500).json({
      error: "Unable to log in."
    });
  }
});

// PLAYER PROFILE
app.get("/api/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, email, demo_balance
       FROM players
       WHERE id = $1`,
      [req.playerId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        error: "Player not found."
      });
    }

    const player = result.rows[0];

    res.json({
      player: {
        id: player.id,
        email: player.email,
        balance: Number(player.demo_balance)
      }
    });

  } catch (error) {
    console.error("Profile error:", error.message);

    res.status(500).json({
      error: "Unable to retrieve player."
    });
  }
});

// SPIN GAME
app.post("/api/spin", authenticate, async (req, res) => {
  const choice = String(req.body.choice || "").toUpperCase();
  const stake = Number(req.body.stake);

  if (!["UP", "DOWN"].includes(choice)) {
    return res.status(400).json({
      error: "Choose UP or DOWN."
    });
  }

  if (
    !Number.isSafeInteger(stake) ||
    stake < 1 ||
    stake > 1000000000
  ) {
    return res.status(400).json({
      error: "Enter a valid whole-number stake."
    });
  }

  let client;

  try {
    client = await pool.connect();

    await client.query("BEGIN");

    const playerResult = await client.query(
      `SELECT id, demo_balance
       FROM players
       WHERE id = $1
       FOR UPDATE`,
      [req.playerId]
    );

    if (playerResult.rows.length === 0) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        error: "Player not found."
      });
    }

    const balanceBefore = Number(
      playerResult.rows[0].demo_balance
    );

    if (stake > balanceBefore) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        error: "Insufficient demo balance."
      });
    }

    // Generate the result on the server.
    const angle = crypto.randomInt(0, 36000) / 100;
    const result = classifyAngle(angle);

    let outcome = "LOSE";
    let balanceAfter = balanceBefore - stake;

    if (result === choice) {
      outcome = "WIN";
      balanceAfter += stake * 2;
    }

    await client.query(
      `UPDATE players
       SET demo_balance = $1
       WHERE id = $2`,
      [balanceAfter, req.playerId]
    );

    // Save selection in both legacy and current column names.
    const roundResult = await client.query(
      `INSERT INTO game_rounds
       (
         player_id,
         choice,
         selected_option,
         stake,
         result,
         outcome,
         balance_before,
         balance_after
       )
       VALUES ($1, $2, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, created_at`,
      [
        req.playerId,
        choice,
        stake,
        result,
        outcome,
        balanceBefore,
        balanceAfter
      ]
    );

    await client.query("COMMIT");

    res.json({
      message: "Round completed.",
      round: {
        id: roundResult.rows[0].id,
        choice,
        selectedOption: choice,
        stake,
        result,
        outcome,
        angle,
        balanceBefore,
        balanceAfter,
        createdAt: roundResult.rows[0].created_at
      }
    });

  } catch (error) {
    if (client) {
      await client.query("ROLLBACK").catch(() => {});
    }

    console.error("Spin error:", error.message);

    res.status(500).json({
      error: "Unable to process this round."
    });

  } finally {
    if (client) {
      client.release();
    }
  }
});

// START SERVER
initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Bottle Spinner API running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error(
      "Database initialization failed:",
      error.message
    );

    process.exit(1);
  });
