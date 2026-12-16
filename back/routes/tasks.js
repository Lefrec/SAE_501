const db = require("../database/connection");
const { requireAuth, requireTripMember } = require("../middleware/auth");

const express = require("express");
const router = express.Router();

// Tasks
router.get("/api/trips/:id/tasks", requireAuth, requireTripMember, (req, res) => {
  db.all(
    `SELECT * FROM Tasks WHERE idTrip = ? ORDER BY idTask`,
    [req.params.id],
    (err, tasks) => {
      if (err) {
        return res.sendStatus(500);
      }

      return res.status(200).json(tasks);
    },
  );
});

router.post("/api/trips/:id/tasks", requireAuth, requireTripMember, (req, res) => {
  const { name, content, completed } = req.body || {};

  if (!name) {
    return res.sendStatus(400);
  }

  db.run(
    `INSERT INTO Tasks (name, content, completed, idTrip) VALUES (?, ?, ?, ?)`,
    [
      name,
      content === undefined ? null : content,
      completed ? 1 : 0,
      req.params.id,
    ],
    (err) => {
      if (err) {
        return res.sendStatus(500);
      }

      return res.sendStatus(201);
    },
  );
});

router.get(
  "/api/trips/:id/tasks/:taskId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT * FROM Tasks WHERE idTask = ? AND idTrip = ?`,
      [req.params.taskId, req.params.id],
      (err, task) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!task) {
          return res.sendStatus(404);
        }

        return res.status(200).json(task);
      },
    );
  },
);

router.patch(
  "/api/trips/:id/tasks/:taskId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const { name, content, completed } = req.body || {};

    if (!name && content === undefined && completed === undefined) {
      return res.sendStatus(400);
    }

    const updates = [];
    const values = [];

    if (name) {
      updates.push("name = ?");
      values.push(name);
    }

    if (content !== undefined) {
      updates.push("content = ?");
      values.push(content);
    }

    if (completed !== undefined) {
      updates.push("completed = ?");
      values.push(completed ? 1 : 0);
    }

    values.push(req.params.taskId, req.params.id);

    db.run(
      `UPDATE Tasks SET ${updates.join(", ")} WHERE idTask = ? AND idTrip = ?`,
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
  },
);

router.delete(
  "/api/trips/:id/tasks/:taskId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.run(
      `DELETE FROM Tasks WHERE idTask = ? AND idTrip = ?`,
      [req.params.taskId, req.params.id],
      function (err) {
        if (err) {
          return res.sendStatus(500);
        }
        if (this.changes === 0) {
          return res.sendStatus(404);
        }

        return res.sendStatus(204);
      },
    );
  },
);

module.exports = router;
