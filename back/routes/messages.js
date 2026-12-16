const db = require("../database/connection");
const { requireAuth, requireTripMember } = require("../middleware/auth");

const express = require("express");
const router = express.Router();

// Messages
router.get(
  "/api/trips/:id/messages",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.all(
      `SELECT * FROM Messages WHERE idTrip = ? ORDER BY idMessage`,
      [req.params.id],
      (err, messages) => {
        if (err) {
          return res.sendStatus(500);
        }

        return res.status(200).json(messages);
      },
    );
  },
);

router.post(
  "/api/trips/:id/messages",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const { content } = req.body || {};

    if (!content) {
      return res.sendStatus(400);
    }

    db.run(
      `INSERT INTO Messages (content, idUser, idTrip) VALUES (?, ?, ?)`,
      [content, req.session.idUser, req.params.id],
      (err) => {
        if (err) {
          return res.sendStatus(500);
        }

        return res.sendStatus(201);
      },
    );
  },
);

router.get(
  "/api/trips/:id/messages/:messageId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT * FROM Messages WHERE idMessage = ? AND idTrip = ?`,
      [req.params.messageId, req.params.id],
      (err, message) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!message) {
          return res.sendStatus(404);
        }

        return res.status(200).json(message);
      },
    );
  },
);

router.patch(
  "/api/trips/:id/messages/:messageId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const { content } = req.body || {};

    if (!content) {
      return res.sendStatus(400);
    }

    db.get(
      `SELECT idUser FROM Messages WHERE idMessage = ? AND idTrip = ?`,
      [req.params.messageId, req.params.id],
      (err, message) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!message) {
          return res.sendStatus(404);
        }
        if (message.idUser !== req.session.idUser) {
          return res.sendStatus(403);
        }

        db.run(
          `UPDATE Messages SET content = ?
          WHERE idMessage = ? AND idTrip = ? AND idUser = ?`,
          [content, req.params.messageId, req.params.id, req.session.idUser],
          (err) => {
            if (err) {
              return res.sendStatus(500);
            }

            return res.sendStatus(200);
          },
        );
      },
    );
  },
);

router.delete(
  "/api/trips/:id/messages/:messageId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT idUser FROM Messages WHERE idMessage = ? AND idTrip = ?`,
      [req.params.messageId, req.params.id],
      (err, message) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!message) {
          return res.sendStatus(404);
        }
        if (message.idUser !== req.session.idUser) {
          return res.sendStatus(403);
        }

        db.run(
          `DELETE FROM Messages
          WHERE idMessage = ? AND idTrip = ? AND idUser = ?`,
          [req.params.messageId, req.params.id, req.session.idUser],
          (err) => {
            if (err) {
              return res.sendStatus(500);
            }

            return res.sendStatus(204);
          },
        );
      },
    );
  },
);

module.exports = router;
