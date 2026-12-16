const db = require("../database/connection");
const ISO = require("iso-8601-regex");
const { requireAuth, requireTripMember } = require("../middleware/auth");
const { normalizeParticipants, validateTripParticipants, saveResourceParticipants, addResourceParticipants, validateResourceSteps } = require("../services/tripParticipants");

const express = require("express");
const router = express.Router();

// Housing
router.get(
  "/api/trips/:id/housing",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.all(
      `SELECT Housing.* FROM Housing
    JOIN Steps ON Steps.idStep = Housing.idStep
    WHERE Steps.idTrip = ? ORDER BY Housing.idHousing`,
      [req.params.id],
      (err, housing) => {
        if (err) {
          return res.sendStatus(500);
        }

        addResourceParticipants(
          housing,
          "idHousing",
          "HousingParticipants",
          "idHousing",
          (err, housing) => {
            if (err) {
              return res.sendStatus(500);
            }
            return res.status(200).json(housing);
          },
        );
      },
    );
  },
);

router.post(
  "/api/trips/:id/housing",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const { name, type, priceCents, dateTimeBegin, dateTimeEnd, idStep } =
      req.body || {};
    const validTypes = ["HOTEL", "HOSTEL", "AIRBNB", "LOCAL", "OTHER"];
    if (
      typeof name !== "string" ||
      !name.trim() ||
      !Number.isSafeInteger(idStep) ||
      idStep <= 0 ||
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
            `INSERT INTO Housing
          (name, type, priceCents, dateTimeBegin, dateTimeEnd, idStep)
          VALUES (?, ?, ?, ?, ?, ?)`,
            [
              name,
              type === undefined ? "OTHER" : type,
              priceCents === undefined ? null : priceCents,
              dateTimeBegin === undefined ? null : dateTimeBegin,
              dateTimeEnd === undefined ? null : dateTimeEnd,
              idStep,
            ],
            function (err) {
              if (err) {
                return res.sendStatus(500);
              }

              saveResourceParticipants(
                "HousingParticipants",
                "idHousing",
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
  "/api/trips/:id/housing/:housingId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT Housing.* FROM Housing
      JOIN Steps ON Steps.idStep = Housing.idStep
      WHERE Housing.idHousing = ? AND Steps.idTrip = ?`,
      [req.params.housingId, req.params.id],
      (err, housing) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!housing) {
          return res.sendStatus(404);
        }

        addResourceParticipants(
          [housing],
          "idHousing",
          "HousingParticipants",
          "idHousing",
          (err, resources) => {
            if (err) {
              return res.sendStatus(500);
            }
            return res.status(200).json(resources[0]);
          },
        );
      },
    );
  },
);

router.patch(
  "/api/trips/:id/housing/:housingId",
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
      "idStep",
    ];
    const updates = {};
    const hasParticipants = Object.prototype.hasOwnProperty.call(
      body,
      "participants",
    );
    const validTypes = ["HOTEL", "HOSTEL", "AIRBNB", "LOCAL", "OTHER"];

    if (Object.keys(body).some((field) => fields.includes(field))) {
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
          (typeof body[field] !== "string" ||
            !ISO.ISO8601Regex.test(body[field]))
        ) {
          return res.sendStatus(400);
        }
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
    }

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
      `SELECT Housing.* FROM Housing
      JOIN Steps ON Steps.idStep = Housing.idStep
      WHERE Housing.idHousing = ? AND Steps.idTrip = ?`,
      [req.params.housingId, req.params.id],
      (err, housing) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!housing) {
          return res.sendStatus(404);
        }

        const idStep =
          updates.idStep === undefined ? housing.idStep : updates.idStep;
        const dateTimeBegin =
          updates.dateTimeBegin === undefined
            ? housing.dateTimeBegin
            : updates.dateTimeBegin;
        const dateTimeEnd =
          updates.dateTimeEnd === undefined
            ? housing.dateTimeEnd
            : updates.dateTimeEnd;
        if (dateTimeBegin && dateTimeEnd && dateTimeEnd < dateTimeBegin) {
          return res.sendStatus(400);
        }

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
                "HousingParticipants",
                "idHousing",
                housing.idHousing,
                participantIds,
                finish,
              );
            }

            db.run(
              `UPDATE Housing SET ${updateFields
                .map((field) => `${field} = ?`)
                .join(", ")} WHERE idHousing = ?`,
              [
                ...updateFields.map((field) => updates[field]),
                housing.idHousing,
              ],
              (err) => {
                if (err) {
                  return finish(err);
                }
                if (hasParticipants) {
                  return saveResourceParticipants(
                    "HousingParticipants",
                    "idHousing",
                    housing.idHousing,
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
  "/api/trips/:id/housing/:housingId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.run(
      `DELETE FROM Housing WHERE idHousing = ?
      AND idStep IN (SELECT idStep FROM Steps WHERE idTrip = ?)`,
      [req.params.housingId, req.params.id],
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
