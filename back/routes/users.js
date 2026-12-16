const db = require("../database/connection");
const bcrypt = require("bcrypt");
const { requireAuth } = require("../middleware/auth");
const SALT = 12;

const express = require("express");
const router = express.Router();

// Users
router.get("/api/users/:id", requireAuth, (req, res) => {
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

router.patch("/api/users/:id", requireAuth, (req, res) => {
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

router.delete("/api/users/:id", requireAuth, (req, res) => {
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

module.exports = router;
