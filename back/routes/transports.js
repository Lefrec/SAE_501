const db = require("../database/connection");
const ISO = require("iso-8601-regex");
const { requireAuth, requireTripMember } = require("../middleware/auth");
const { normalizeParticipants, validateTripParticipants, saveResourceParticipants, addResourceParticipants, validateResourceSteps } = require("../services/tripParticipants");

const express = require("express");
const router = express.Router();

// Transports
router.get(
  "/api/trips/:id/transports",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.all(
      `SELECT * FROM Transports WHERE idTrip = ? ORDER BY idTransport`,
      [req.params.id],
      (err, transports) => {
        if (err) {
          return res.sendStatus(500);
        }
        addResourceParticipants(
          transports,
          "idTransport",
          "TransportParticipants",
          "idTransport",
          (err, transports) => {
            if (err) {
              return res.sendStatus(500);
            }
            return res.status(200).json(transports);
          },
        );
      },
    );
  },
);

router.post(
  "/api/trips/:id/transports",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const {
      name,
      type,
      priceCents,
      dateTimeBegin,
      dateTimeEnd,
      fromStepId,
      toStepId,
    } = req.body || {};
    const validTypes = [
      "CAR",
      "TRAIN",
      "PLANE",
      "BUS",
      "BOAT",
      "BIKE",
      "OTHER",
    ];
    if (
      typeof name !== "string" ||
      !name.trim() ||
      !Number.isSafeInteger(fromStepId) ||
      fromStepId <= 0 ||
      !Number.isSafeInteger(toStepId) ||
      toStepId <= 0 ||
      fromStepId === toStepId ||
      (type !== undefined && type !== null && !validTypes.includes(type)) ||
      (priceCents !== undefined &&
        priceCents !== null &&
        (!Number.isSafeInteger(priceCents) || priceCents < 0)) ||
      (dateTimeBegin !== undefined &&
        dateTimeBegin !== null &&
        (typeof dateTimeBegin !== "string" ||
          !ISO.ISO8601Regex.test(dateTimeBegin))) ||
      (dateTimeEnd !== undefined &&
        dateTimeEnd !== null &&
        (typeof dateTimeEnd !== "string" ||
          !ISO.ISO8601Regex.test(dateTimeEnd))) ||
      (dateTimeBegin && dateTimeEnd && dateTimeEnd < dateTimeBegin)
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
    validateResourceSteps(
      req.params.id,
      [fromStepId, toStepId],
      (err, validSteps) => {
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
              `INSERT INTO Transports
              (name, type, priceCents, dateTimeBegin, dateTimeEnd, idTrip,
              fromStepId, toStepId)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
              [
                name,
                type === undefined ? "OTHER" : type,
                priceCents === undefined ? null : priceCents,
                dateTimeBegin === undefined ? null : dateTimeBegin,
                dateTimeEnd === undefined ? null : dateTimeEnd,
                req.params.id,
                fromStepId,
                toStepId,
              ],
              function (err) {
                if (err) {
                  return res.sendStatus(500);
                }
                saveResourceParticipants(
                  "TransportParticipants",
                  "idTransport",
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
      },
    );
  },
);

router.get(
  "/api/trips/:id/transports/:transportId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT * FROM Transports WHERE idTransport = ? AND idTrip = ?`,
      [req.params.transportId, req.params.id],
      (err, transport) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!transport) {
          return res.sendStatus(404);
        }
        addResourceParticipants(
          [transport],
          "idTransport",
          "TransportParticipants",
          "idTransport",
          (err, transports) => {
            if (err) {
              return res.sendStatus(500);
            }
            return res.status(200).json(transports[0]);
          },
        );
      },
    );
  },
);

router.patch(
  "/api/trips/:id/transports/:transportId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const body = req.body || {};
    const fields = [
      "name",
      "type",
      "priceCents",
      "dateTimeBegin",
      "dateTimeEnd",
      "fromStepId",
      "toStepId",
    ];
    const updates = {};
    const hasParticipants = Object.prototype.hasOwnProperty.call(
      body,
      "participants",
    );
    const validTypes = [
      "CAR",
      "TRAIN",
      "PLANE",
      "BUS",
      "BOAT",
      "BIKE",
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
    for (const field of ["dateTimeBegin", "dateTimeEnd"]) {
      if (
        body[field] !== undefined &&
        body[field] !== null &&
        (typeof body[field] !== "string" || !ISO.ISO8601Regex.test(body[field]))
      ) {
        return res.sendStatus(400);
      }
    }
    for (const field of ["fromStepId", "toStepId"]) {
      if (
        body[field] !== undefined &&
        (!Number.isSafeInteger(body[field]) || body[field] <= 0)
      ) {
        return res.sendStatus(400);
      }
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
      `SELECT * FROM Transports WHERE idTransport = ? AND idTrip = ?`,
      [req.params.transportId, req.params.id],
      (err, transport) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!transport) {
          return res.sendStatus(404);
        }

        const fromStepId =
          updates.fromStepId === undefined
            ? transport.fromStepId
            : updates.fromStepId;
        const toStepId =
          updates.toStepId === undefined
            ? transport.toStepId
            : updates.toStepId;
        const dateTimeBegin =
          updates.dateTimeBegin === undefined
            ? transport.dateTimeBegin
            : updates.dateTimeBegin;
        const dateTimeEnd =
          updates.dateTimeEnd === undefined
            ? transport.dateTimeEnd
            : updates.dateTimeEnd;
        if (
          fromStepId === toStepId ||
          (dateTimeBegin && dateTimeEnd && dateTimeEnd < dateTimeBegin)
        ) {
          return res.sendStatus(400);
        }

        validateResourceSteps(
          req.params.id,
          [fromStepId, toStepId],
          (err, validSteps) => {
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
                  "TransportParticipants",
                  "idTransport",
                  transport.idTransport,
                  participantIds,
                  finish,
                );
              }
              db.run(
                `UPDATE Transports SET ${updateFields
                  .map((field) => `${field} = ?`)
                  .join(", ")} WHERE idTransport = ? AND idTrip = ?`,
                [
                  ...updateFields.map((field) => updates[field]),
                  transport.idTransport,
                  req.params.id,
                ],
                (err) => {
                  if (err) {
                    return finish(err);
                  }
                  if (hasParticipants) {
                    return saveResourceParticipants(
                      "TransportParticipants",
                      "idTransport",
                      transport.idTransport,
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
          },
        );
      },
    );
  },
);

router.delete(
  "/api/trips/:id/transports/:transportId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.run(
      `DELETE FROM Transports WHERE idTransport = ? AND idTrip = ?`,
      [req.params.transportId, req.params.id],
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
