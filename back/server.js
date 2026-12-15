const express = require("express");
const session = require("express-session");
const cors = require("cors");
const app = express();

const sqlite3 = require("sqlite3").verbose();
const db = new sqlite3.Database("./database/trip.db");

const bcrypt = require("bcrypt");
const SALT = 12;

const PORT = 3000;

app.use(express.json());
app.use(cors({ origin: `http://localhsot:${PORT}`, credentials: true }));
app.use(
  session({
    name: "connect.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: false,
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24 * 7,
    },
  }),
);

// Middleware
function requireAuth(req, res, next) {
  if (!req.session.idUser) {
    return res.sendStatus(401);
  }
  next();
}

// API routes
app.get("/api/status", (req, res) => {
  res.json({
    status: "Running",
    timestamp: new Date().toISOString(),
  });
});

// AUTH
app.post("/api/auth/signin", (req, res) => {
  const { name, email, password } = req.body || {};

  if (!name || !email || !password) {
    return res.sendStatus(400);
  }

  const passwordHash = bcrypt.hashSync(password, SALT);

  db.get(`SELECT * FROM Users WHERE email=?`, [req.body.email], (err, data) => {
    if (err) {
      return res.sendStatus(500);
    } else if (data) {
      return res.sendStatus(403);
    } else {
      db.run(
        `INSERT INTO Users (name, email, passwordHash) VALUES (?, ?, ?)`,
        [req.body.name, req.body.email, passwordHash],
        (err) => {
          if (err) {
            return res.sendStatus(500);
          } else {
            return res.status(201).redirect(307, "/api/auth/login");
          }
        },
      );
    }
  });
});

app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body || {};

  if (!email || !password) {
    return res.sendStatus(400);
  }

  db.get(`SELECT * FROM Users WHERE email=?`, [email], (err, data) => {
    if (err) {
      return res.sendStatus(500);
    } else if (!data) {
      return res.sendStatus(404);
    } else {
      const validPassword = bcrypt.compareSync(password, data.passwordHash);
      if (!validPassword) {
        return res.sendStatus(403);
      } else {
        req.session.regenerate((err) => {
          if (err) {
            return res.sendStatus(500);
          } else {
            req.session.idUser = data.idUser;
            res.status(200).json({
              user: { id: data.idUser, name: data.name, email: data.email },
            });
          }
        });
      }
    }
  });
});

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      res.sendStatus(500);
    }

    res.clearCookie("connect.sid");
    res.status(204).end();
  });
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  db.get(
    `SELECT idUser, name, email FROM Users WHERE idUser = ?`,
    [req.session.idUser],
    (err, data) => {
      if (err) {
        return res.sendStatus(500);
      } else if (!data) {
        return res.sendStatus(404);
      } else {
        return res.status(200).json({
          user: { id: data.idUser, name: data.name, email: data.email },
        });
      }
    },
  );
});

// CRUD OPERATIONS

// User
app.get("/api/users/:id", requireAuth, (req, res) => {
  const { id } = req.params;

  db.get(
    `SELECT idUser, name, email FROM Users WHERE idUser = ?`,
    [id],
    (err, data) => {
      if (err) {
        return res.sendStatus(500);
      } else if (!data) {
        return res.sendStatus(404);
      } else {
        return res.status(200).json({
          user: { id: data.idUser, name: data.name, email: data.email },
        });
      }
    },
  );
});

app.patch("/api/users/:id", requireAuth, (req, res) => {
  const { id } = req.params;
  const { name, password } = req.body || {};

  if (!name && !password) {
    return res.sendStatus(400);
  }

  if (req.session.idUser != req.params.id) {
    return res.sendStatus(403);
  }

  if (name) {
    db.run(
      `UPDATE Users SET name = ? WHERE idUser = ?`,
      [name, id],
      (err, data) => {
        if (err) {
          return res.sendStatus(500);
        }
      },
    );
  }

  if (password) {
    const passwordHash = bcrypt.hashSync(password, SALT);

    db.run(
      `UPDATE Users SET passwordHash = ? WHERE idUser = ?`,
      [passwordHash, id],
      (err, data) => {
        if (err) {
          return res.sendStatus(500);
        }
      },
    );
  }

  return res.sendStatus(200);
});

app.delete("/api/users/:id", requireAuth, (req, res) => {
  const { id } = req.params;

  if (req.session.idUser != req.params.id) {
    return res.sendStatus(403);
  }

  db.run(`DELETE FROM Users WHERE idUser = ?`, [id], (err) => {
    if (err) {
      return res.sendStatus(500);
    } else {
      return res.status(204);
    }
  });
});

// start server
app.listen(PORT, () =>
  console.log(`Serveur démarré sur http://localhost:${PORT}`),
);
