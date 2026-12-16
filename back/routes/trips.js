const db = require("../database/connection");
const ISO = require("iso-8601-regex");
const crypto = require("node:crypto");
const { requireAuth, requireTripMember } = require("../middleware/auth");
const { hashInvitationToken, INVITATION_LIFETIME_MS } = require("../services/invitations");
const { removeTripMemberParticipants } = require("../services/tripParticipants");

const express = require("express");
const router = express.Router();

// Trips
// Create both the Trip and the related entry in TripMembers
router.post("/api/trips", requireAuth, (req, res) => {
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

router.get("/api/trips", requireAuth, (req, res) => {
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

router.get("/api/trips/:id", requireAuth, requireTripMember, (req, res) => {
  const { id } = req.params;

  db.get(`SELECT * FROM Trips WHERE idTrip = ?`, [id], (err, trip) => {
    if (err) {
      return res.sendStatus(500);
    }
    if (!trip) {
      return res.sendStatus(404);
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
  });
});

router.patch("/api/trips/:id", requireAuth, requireTripMember, (req, res) => {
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

router.delete("/api/trips/:id", requireAuth, (req, res) => {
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

// Trip invitations and leave
router.post(
  "/api/trips/:id/invitations",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const token = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashInvitationToken(token);
    const expiresAt = new Date(
      Date.now() + INVITATION_LIFETIME_MS,
    ).toISOString();

    db.run(
      `INSERT INTO TripInvitations (idTrip, createdBy, tokenHash, expiresAt)
      VALUES (?, ?, ?, ?)`,
      [req.params.id, req.session.idUser, tokenHash, expiresAt],
      (err) => {
        if (err) {
          return res.sendStatus(500);
        }

        return res.status(201).json({
          invitePath: `${token}`,
          expiresAt,
        });
      },
    );
  },
);

router.get("/api/invitations/:token", (req, res) => {
  const tokenHash = hashInvitationToken(req.params.token);
  if (!tokenHash) {
    return res.sendStatus(404);
  }

  db.get(
    `SELECT TripInvitations.expiresAt, Trips.idTrip, Trips.name
    FROM TripInvitations
    JOIN Trips ON Trips.idTrip = TripInvitations.idTrip
    WHERE TripInvitations.tokenHash = ? AND TripInvitations.revokedAt IS NULL`,
    [tokenHash],
    (err, invitation) => {
      if (err) {
        return res.sendStatus(500);
      }
      if (!invitation) {
        return res.sendStatus(404);
      }

      const expiryTime = Date.parse(invitation.expiresAt);
      if (!Number.isFinite(expiryTime) || expiryTime <= Date.now()) {
        return res.sendStatus(410);
      }

      return res.status(200).json({
        idTrip: invitation.idTrip,
        tripName: invitation.name,
        expiresAt: invitation.expiresAt,
      });
    },
  );
});

router.post("/api/invitations/:token/accept", requireAuth, (req, res) => {
  const tokenHash = hashInvitationToken(req.params.token);
  if (!tokenHash) {
    return res.sendStatus(404);
  }

  db.get(
    `SELECT idTrip, expiresAt
      FROM TripInvitations
      WHERE tokenHash = ? AND revokedAt IS NULL`,
    [tokenHash],
    (err, invitation) => {
      if (err) {
        return res.sendStatus(500);
      }
      if (!invitation) {
        return res.sendStatus(404);
      }

      const expiryTime = Date.parse(invitation.expiresAt);
      if (!Number.isFinite(expiryTime) || expiryTime <= Date.now()) {
        return res.sendStatus(410);
      }

      db.run(
        `INSERT OR IGNORE INTO TripMembers (idUser, idTrip)
          VALUES (?, ?)`,
        [req.session.idUser, invitation.idTrip],
        function (err) {
          if (err) {
            return res.sendStatus(500);
          }

          return res.status(200).json({
            idTrip: invitation.idTrip,
            joined: this.changes > 0,
          });
        },
      );
    },
  );
});

router.delete(
  "/api/trips/:id/invitations/:invitationId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    db.get(
      `SELECT TripInvitations.createdBy, TripMembers.owner
      FROM TripInvitations
      LEFT JOIN TripMembers
        ON TripMembers.idTrip = TripInvitations.idTrip
        AND TripMembers.idUser = ?
      WHERE TripInvitations.idInvitation = ?
        AND TripInvitations.idTrip = ?`,
      [req.session.idUser, req.params.invitationId, req.params.id],
      (err, invitation) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!invitation) {
          return res.sendStatus(404);
        }
        if (
          invitation.createdBy !== req.session.idUser &&
          invitation.owner !== 1
        ) {
          return res.sendStatus(403);
        }

        db.run(
          `UPDATE TripInvitations
          SET revokedAt = ?
          WHERE idInvitation = ? AND revokedAt IS NULL`,
          [new Date().toISOString(), req.params.invitationId],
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

router.delete(
  "/api/trips/:id/members/:userId",
  requireAuth,
  requireTripMember,
  (req, res) => {
    const targetUserId = Number(req.params.userId);
    if (!Number.isSafeInteger(targetUserId) || targetUserId <= 0) {
      return res.sendStatus(400);
    }

    db.get(
      `SELECT target.owner AS targetOwner, requester.owner AS requesterOwner
      FROM TripMembers AS target
      JOIN TripMembers AS requester
        ON requester.idTrip = target.idTrip
      WHERE target.idTrip = ?
        AND target.idUser = ?
        AND requester.idUser = ?`,
      [req.params.id, targetUserId, req.session.idUser],
      (err, membership) => {
        if (err) {
          return res.sendStatus(500);
        }
        if (!membership) {
          return res.sendStatus(404);
        }

        const isLeavingSelf = targetUserId === req.session.idUser;
        const isOwner = membership.requesterOwner === 1;
        if (!isOwner && !isLeavingSelf) {
          return res.sendStatus(403);
        }

        if (membership.targetOwner === 1) {
          return res.status(409).json({
            error:
              "The trip owner cannot leave until ownership is transferred.",
          });
        }

        removeTripMemberParticipants(req.params.id, targetUserId, (err) => {
          if (err) {
            return res.sendStatus(500);
          }

          db.run(
            `DELETE FROM TripMembers WHERE idTrip = ? AND idUser = ?`,
            [req.params.id, targetUserId],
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
        });
      },
    );
  },
);

module.exports = router;
