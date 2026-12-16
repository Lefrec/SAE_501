const db = require("../database/connection");
const ISO = require("iso-8601-regex");
const { requireAuth, requireTripMember } = require("../middleware/auth");

const express = require("express");
const router = express.Router();

// Steps
router.get("/api/trips/:id/steps", requireAuth, requireTripMember, (req, res) => {
  db.all(
    `SELECT * FROM Steps WHERE idTrip = ? ORDER BY position`,
    [req.params.id],
    (err, steps) => {
      if (err) {
        return res.sendStatus(500);
      }

      return res.status(200).json(steps);
    },
  );
});

router.post("/api/trips/:id/steps", requireAuth, requireTripMember, (req, res) => {
  const { name, dateBegin, dateEnd, lat, lon, position } = req.body || {};

  if (
    !name ||
    lat === undefined ||
    lat < -90 ||
    lat > 90 ||
    lon === undefined ||
    lon < -180 ||
    lon > 180 ||
    position === undefined
  ) {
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
    `INSERT INTO Steps (name, dateBegin, dateEnd, lat, lon, position, idTrip)
    VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      name,
      dateBegin || null,
      dateEnd || null,
      lat,
      lon,
      position,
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
  "/api/trips/:id/steps/:stepId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT * FROM Steps WHERE idStep = ? AND idTrip = ?`,
      [req.params.stepId, req.params.id],
      (err, step) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!step) {
          return res.sendStatus(404);
        }

        return res.status(200).json(step);
      },
    );
  },
);

router.patch(
  "/api/trips/:id/steps/:stepId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const { name, dateBegin, dateEnd, lat, lon, position } = req.body || {};

    if (
      !name &&
      !dateBegin &&
      !dateEnd &&
      lat === undefined &&
      lon === undefined &&
      position === undefined
    ) {
      return res.sendStatus(400);
    }

    if (
      (dateBegin && !ISO.ISO8601Regex.test(dateBegin)) ||
      (dateEnd && !ISO.ISO8601Regex.test(dateEnd)) ||
      (lat !== undefined && (lat < -90 || lat > 90)) ||
      (lon !== undefined && (lon < -180 || lon > 180))
    ) {
      return res.sendStatus(400);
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

    if (lat !== undefined) {
      updates.push("lat = ?");
      values.push(lat);
    }

    if (lon !== undefined) {
      updates.push("lon = ?");
      values.push(lon);
    }

    if (position !== undefined) {
      updates.push("position = ?");
      values.push(position);
    }

    values.push(req.params.stepId, req.params.id);

    db.run(
      `UPDATE Steps SET ${updates.join(", ")} WHERE idStep = ? AND idTrip = ?`,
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
  "/api/trips/:id/steps/:stepId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.run(
      `DELETE FROM Steps WHERE idStep = ? AND idTrip = ?`,
      [req.params.stepId, req.params.id],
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
