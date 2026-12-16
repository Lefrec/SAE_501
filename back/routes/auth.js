const db = require("../database/connection");
const bcrypt = require("bcrypt");
const { requireAuth } = require("../middleware/auth");
const SALT = 12;

const express = require("express");
const router = express.Router();

// AUTH
router.post("/api/auth/signin", (req, res) => {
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

router.post("/api/auth/login", (req, res) => {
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

router.post("/api/auth/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      res.sendStatus(500);
    }

    res.clearCookie("connect.sid");
    res.status(204).end();
  });
});

router.get("/api/auth/me", requireAuth, (req, res) => {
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

module.exports = router;
