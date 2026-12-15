const ISO = require("iso-8601-regex");

const express = require("express");
const session = require("express-session");
const cors = require("cors");
const app = express();

const sqlite3 = require("sqlite3").verbose();
const db = new sqlite3.Database("./database/trip.db");
db.run("PRAGMA foreign_keys = ON");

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

  db.get(`SELECT * FROM Users WHERE email=?`, [req.body.email], (err, user) => {
    if (err) {
      return res.sendStatus(500);
    } else if (user) {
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

  db.get(`SELECT * FROM Users WHERE email=?`, [email], (err, user) => {
    if (err) {
      return res.sendStatus(500);
    } else if (!user) {
      return res.sendStatus(404);
    } else {
      const validPassword = bcrypt.compareSync(password, user.passwordHash);
      if (!validPassword) {
        return res.sendStatus(403);
      } else {
        req.session.regenerate((err) => {
          if (err) {
            return res.sendStatus(500);
          } else {
            req.session.idUser = user.idUser;
            res.status(200).json({
              idUser: user.idUser,
              name: user.name,
              email: user.email,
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
    (err, user) => {
      if (err) {
        return res.sendStatus(500);
      } else if (!user) {
        return res.sendStatus(404);
      } else {
        return res.status(200).json(user);
      }
    },
  );
});

// CRUD OPERATIONS

// Users
app.get("/api/users/:id", requireAuth, (req, res) => {
  const { id } = req.params;

  db.get(
    `SELECT idUser, name, email FROM Users WHERE idUser = ?`,
    [id],
    (err, user) => {
      if (err) {
        return res.sendStatus(500);
      } else if (!user) {
        return res.sendStatus(404);
      } else {
        return res.status(200).json(user);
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

  const updates = [];
  const values = [];

  if (name) {
    updates.push("name = ?");
    values.push(name);
  }

  if (password) {
    const passwordHash = bcrypt.hashSync(password, SALT);
    updates.push("passwordHash = ?");
    values.push(passwordHash);
  }

  values.push(id);

  db.run(
    `UPDATE Users SET ${updates.join(", ")} WHERE idUser = ?`,
    values,
    function (err) {
      if (err) {
        return res.sendStatus(500);
      }

      if (this.changes === 0) {
        return res.sendStatus(404);
      }

      return res.sendStatus(200);
    },
  );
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
      return res.sendStatus(204);
    }
  });
});

// Trips
// Create both the Trip and the related entry in TripMembers
app.post("/api/trips", requireAuth, (req, res) => {
  const { name, dateBegin, dateEnd } = req.body || {};

  if (!name) {
    return res.sendStatus(400);
  }

  if (
    (dateBegin && !ISO.ISO8601Regex.test(dateBegin)) ||
    (dateEnd && !ISO.ISO8601Regex.test(dateEnd))
  ) {
    return res
      .status(400)
      .json("Invalid date format provided, expecting ISO string");
  }

  db.run(
    `INSERT INTO Trips (name, dateBegin, dateEnd) VALUES (?, ?, ?)`,
    [name, dateBegin, dateEnd],
    // using regular function instead of => to get access to 'this' later
    function (err) {
      if (err) {
        return res.sendStatus(500);
      }

      const idTrip = this.lastID;

      db.run(
        `INSERT INTO TripMembers (idUser, idTrip, owner) VALUES (?, ?, 1)`,
        [req.session.idUser, idTrip],
        (err) => {
          if (err) {
            return res.sendStatus(500);
          } else {
            return res.sendStatus(201);
          }
        },
      );
    },
  );
});

app.get("/api/trips", requireAuth, (req, res) => {
  db.all(
    `SELECT Trips.*
    FROM Trips
    JOIN TripMembers ON TripMembers.idTrip = Trips.idTrip
    WHERE TripMembers.idUser = ?
    ORDER BY Trips.idTrip`,
    [req.session.idUser],
    (err, trips) => {
      if (err) {
        return res.sendStatus(500);
      }

      return res.status(200).json(trips);
    },
  );
});

app.get("/api/trips/:id", requireAuth, (req, res) => {
  const { id } = req.params;

  db.get(`SELECT * FROM Trips WHERE idTrip = ?`, [id], (err, trip) => {
    if (err) {
      return res.sendStatus(500);
    }
    if (!trip) {
      return res.sendStatus(404);
    }

    db.get(
      `SELECT 1 FROM TripMembers WHERE idTrip = ? AND idUser = ?`,
      [id, req.session.idUser],
      (err, membership) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!membership) {
          return res.sendStatus(403);
        }

        db.all(
          `
            SELECT Users.idUser, Users.name, TripMembers.owner
            FROM TripMembers
            JOIN Users ON Users.idUser = TripMembers.idUser
            WHERE TripMembers.idTrip = ?
            ORDER BY Users.name`,
          [id],
          (err, users) => {
            if (err) {
              return res.sendStatus(500);
            }

            return res.status(200).json({ ...trip, users });
          },
        );
      },
    );
  });
});

app.patch("/api/trips/:id", requireAuth, (req, res) => {
  const { id } = req.params;

  const { name, dateBegin, dateEnd } = req.body || {};

  if (!name && !dateBegin && !dateEnd) {
    return res.sendStatus(400);
  }

  if (
    (dateBegin && !ISO.ISO8601Regex.test(dateBegin)) ||
    (dateEnd && !ISO.ISO8601Regex.test(dateEnd))
  ) {
    return res
      .status(400)
      .json("Invalid date format provided, expecting ISO string");
  }

  const updates = [];
  const values = [];

  if (name) {
    updates.push("name = ?");
    values.push(name);
  }

  if (dateBegin) {
    updates.push("dateBegin = ?");
    values.push(dateBegin);
  }

  if (dateEnd) {
    updates.push("dateEnd = ?");
    values.push(dateEnd);
  }

  values.push(id);

  db.run(
    `UPDATE Trips SET ${updates.join(", ")} WHERE idTrip = ?`,
    values,
    function (err) {
      if (err) {
        return res.sendStatus(500);
      }

      if (this.changes === 0) {
        return res.sendStatus(404);
      }

      return res.sendStatus(200);
    },
  );
});

app.delete("/api/trips/:id", requireAuth, (req, res) => {
  const { id } = req.params;

  db.get(
    `SELECT 1 FROM TripMembers WHERE idTrip = ? AND idUser = ? AND owner = 1`,
    [id, req.session.idUser],
    (err, membership) => {
      if (err) {
        return res.sendStatus(500);
      }
      if (!membership) {
        return res.sendStatus(403);
      }

      db.run(`DELETE FROM Trips WHERE idTrip = ?`, [id], (err, users) => {
        if (err) {
          return res.sendStatus(500);
        } else {
          return res.sendStatus(204);
        }
      });
    },
  );
});

// start server
app.listen(PORT, () =>
  console.log(`Serveur démarré sur http://localhost:${PORT}`),
);
