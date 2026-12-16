const db = require("../database/connection");
const ISO = require("iso-8601-regex");
const { requireAuth, requireTripMember } = require("../middleware/auth");
const { normalizeParticipants, validateTripParticipants, saveResourceParticipants, addResourceParticipants, validateResourceSteps } = require("../services/tripParticipants");

const express = require("express");
const router = express.Router();

// Activities
router.get(
  "/api/trips/:id/activities",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.all(
      `SELECT Activities.* FROM Activities
      JOIN Steps ON Steps.idStep = Activities.idStep
      WHERE Steps.idTrip = ? ORDER BY Activities.idActivity`,
      [req.params.id],
      (err, activities) => {
        if (err) {
          return res.sendStatus(500);
        }

        addResourceParticipants(
          activities,
          "idActivity",
          "ActivityParticipants",
          "idActivity",
          (err, activities) => {
            if (err) {
              return res.sendStatus(500);
            }
            return res.status(200).json(activities);
          },
        );
      },
    );
  },
);

router.post(
  "/api/trips/:id/activities",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const { name, type, priceCents, dateTime, idStep } = req.body || {};
    const validTypes = [
      "RESTAURANT",
      "MUSEUM",
      "HISTORIC SITE",
      "ZOO",
      "OTHER",
    ];
    if (
      typeof name !== "string" ||
      !name.trim() ||
      !Number.isSafeInteger(idStep) ||
      idStep <= 0 ||
      (type !== undefined && type !== null && !validTypes.includes(type)) ||
      (priceCents !== undefined &&
        priceCents !== null &&
        (!Number.isSafeInteger(priceCents) || priceCents < 0)) ||
      (dateTime !== undefined &&
        dateTime !== null &&
        (typeof dateTime !== "string" || !ISO.ISO8601Regex.test(dateTime)))
    ) {
      return res.sendStatus(400);
    }

    const participantIds =
      req.body.participants === undefined
        ? [req.session.idUser]
        : normalizeParticipants(req.body.participants);
    if (!participantIds) {
      return res.sendStatus(400);
    }

    validateResourceSteps(req.params.id, [idStep], (err, validSteps) => {
      if (err) {
        return res.sendStatus(500);
      }
      if (!validSteps) {
        return res.sendStatus(400);
      }
      validateTripParticipants(
        req.params.id,
        participantIds,
        (err, validParticipants) => {
          if (err) {
            return res.sendStatus(500);
          }
          if (!validParticipants) {
            return res.sendStatus(400);
          }

          db.run(
            `INSERT INTO Activities (name, type, priceCents, dateTime, idStep)
            VALUES (?, ?, ?, ?, ?)`,
            [
              name,
              type === undefined ? "OTHER" : type,
              priceCents === undefined ? null : priceCents,
              dateTime === undefined ? null : dateTime,
              idStep,
            ],
            function (err) {
              if (err) {
                return res.sendStatus(500);
              }
              saveResourceParticipants(
                "ActivityParticipants",
                "idActivity",
                this.lastID,
                participantIds,
                (err) => {
                  if (err) {
                    return res.sendStatus(500);
                  }
                  return res.sendStatus(201);
                },
              );
            },
          );
        },
      );
    });
  },
);

router.get(
  "/api/trips/:id/activities/:activityId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT Activities.* FROM Activities
      JOIN Steps ON Steps.idStep = Activities.idStep
      WHERE Activities.idActivity = ? AND Steps.idTrip = ?`,
      [req.params.activityId, req.params.id],
      (err, activity) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!activity) {
          return res.sendStatus(404);
        }
        addResourceParticipants(
          [activity],
          "idActivity",
          "ActivityParticipants",
          "idActivity",
          (err, activities) => {
            if (err) {
              return res.sendStatus(500);
            }
            return res.status(200).json(activities[0]);
          },
        );
      },
    );
  },
);

router.patch(
  "/api/trips/:id/activities/:activityId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const body = req.body || {};
    const fields = ["name", "type", "priceCents", "dateTime", "idStep"];
    const updates = {};
    const hasParticipants = Object.prototype.hasOwnProperty.call(
      body,
      "participants",
    );
    const validTypes = [
      "RESTAURANT",
      "MUSEUM",
      "HISTORIC SITE",
      "ZOO",
      "OTHER",
    ];

    if (
      body.name !== undefined &&
      (typeof body.name !== "string" || !body.name.trim())
    ) {
      return res.sendStatus(400);
    }
    if (
      body.type !== undefined &&
      body.type !== null &&
      !validTypes.includes(body.type)
    ) {
      return res.sendStatus(400);
    }
    if (
      body.priceCents !== undefined &&
      body.priceCents !== null &&
      (!Number.isSafeInteger(body.priceCents) || body.priceCents < 0)
    ) {
      return res.sendStatus(400);
    }
    if (
      body.dateTime !== undefined &&
      body.dateTime !== null &&
      (typeof body.dateTime !== "string" ||
        !ISO.ISO8601Regex.test(body.dateTime))
    ) {
      return res.sendStatus(400);
    }
    if (
      body.idStep !== undefined &&
      (!Number.isSafeInteger(body.idStep) || body.idStep <= 0)
    ) {
      return res.sendStatus(400);
    }
    fields.forEach((field) => {
      if (Object.prototype.hasOwnProperty.call(body, field)) {
        updates[field] = body[field];
      }
    });
    if (Object.keys(updates).length === 0 && !hasParticipants) {
      return res.sendStatus(400);
    }
    const participantIds = hasParticipants
      ? normalizeParticipants(body.participants)
      : null;
    if (hasParticipants && !participantIds) {
      return res.sendStatus(400);
    }

    db.get(
      `SELECT Activities.* FROM Activities
      JOIN Steps ON Steps.idStep = Activities.idStep
      WHERE Activities.idActivity = ? AND Steps.idTrip = ?`,
      [req.params.activityId, req.params.id],
      (err, activity) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!activity) {
          return res.sendStatus(404);
        }

        const idStep =
          updates.idStep === undefined ? activity.idStep : updates.idStep;
        validateResourceSteps(req.params.id, [idStep], (err, validSteps) => {
          if (err) {
            return res.sendStatus(500);
          }
          if (!validSteps) {
            return res.sendStatus(400);
          }

          const saveChanges = () => {
            const finish = (err) => {
              if (err) {
                return res.sendStatus(500);
              }
              return res.sendStatus(200);
            };
            const updateFields = Object.keys(updates);
            if (updateFields.length === 0) {
              return saveResourceParticipants(
                "ActivityParticipants",
                "idActivity",
                activity.idActivity,
                participantIds,
                finish,
              );
            }
            db.run(
              `UPDATE Activities SET ${updateFields
                .map((field) => `${field} = ?`)
                .join(", ")} WHERE idActivity = ?`,
              [
                ...updateFields.map((field) => updates[field]),
                activity.idActivity,
              ],
              (err) => {
                if (err) {
                  return finish(err);
                }
                if (hasParticipants) {
                  return saveResourceParticipants(
                    "ActivityParticipants",
                    "idActivity",
                    activity.idActivity,
                    participantIds,
                    finish,
                  );
                }
                return finish(null);
              },
            );
          };

          if (!hasParticipants) {
            return saveChanges();
          }
          validateTripParticipants(
            req.params.id,
            participantIds,
            (err, validParticipants) => {
              if (err) {
                return res.sendStatus(500);
              }
              if (!validParticipants) {
                return res.sendStatus(400);
              }
              return saveChanges();
            },
          );
        });
      },
    );
  },
);

router.delete(
  "/api/trips/:id/activities/:activityId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.run(
      `DELETE FROM Activities WHERE idActivity = ?
      AND idStep IN (SELECT idStep FROM Steps WHERE idTrip = ?)`,
      [req.params.activityId, req.params.id],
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
