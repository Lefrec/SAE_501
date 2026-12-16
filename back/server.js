const ISO = require("iso-8601-regex");

const express = require("express");
const session = require("express-session");
const cors = require("cors");
const app = express();

const sqlite3 = require("sqlite3").verbose();
const db = new sqlite3.Database("./database/trip.db");
db.run("PRAGMA foreign_keys = ON");

const crypto = require("node:crypto");
const bcrypt = require("bcrypt");
const SALT = 12;

const PORT = 3000;
const INVITATION_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;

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

function requireTripMember(req, res, next) {
  db.get(
    `SELECT Trips.idTrip, TripMembers.idUser AS memberId
    FROM Trips
    LEFT JOIN TripMembers
      ON TripMembers.idTrip = Trips.idTrip AND TripMembers.idUser = ?
    WHERE Trips.idTrip = ?`,
    [req.session.idUser, req.params.id],
    (err, trip) => {
      if (err) {
        return res.sendStatus(500);
      }
      if (!trip) {
        return res.sendStatus(404);
      }
      if (trip.memberId === null) {
        return res.sendStatus(403);
      }

      next();
    },
  );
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

app.get("/api/trips/:id", requireAuth, requireTripMember, (req, res) => {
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

app.patch("/api/trips/:id", requireAuth, requireTripMember, (req, res) => {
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

// Trip invitations and leave
app.post(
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

app.get("/api/invitations/:token", (req, res) => {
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

app.post("/api/invitations/:token/accept", requireAuth, (req, res) => {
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

app.delete(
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

app.delete(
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

// Steps
app.get("/api/trips/:id/steps", requireAuth, requireTripMember, (req, res) => {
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

app.post("/api/trips/:id/steps", requireAuth, requireTripMember, (req, res) => {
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

app.get(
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

app.patch(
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

app.delete(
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

// Housing
app.get(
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

app.post(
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

app.get(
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

app.patch(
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

app.delete(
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

// Activities
app.get(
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

app.post(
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

app.get(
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

app.patch(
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

app.delete(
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

// Transports
app.get(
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

app.post(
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

app.get(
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

app.patch(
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

app.delete(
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

// Tasks
app.get("/api/trips/:id/tasks", requireAuth, requireTripMember, (req, res) => {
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

app.post("/api/trips/:id/tasks", requireAuth, requireTripMember, (req, res) => {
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

app.get(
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

app.patch(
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

app.delete(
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

// Messages
app.get(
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

app.post(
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

app.get(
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

app.patch(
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

app.delete(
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

// start server
app.listen(PORT, () =>
  console.log(`Serveur démarré sur http://localhost:${PORT}`),
);

// helpers

function hashInvitationToken(token) {
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) {
    return null;
  }

  return crypto.createHash("sha256").update(token).digest("hex");
}

// Trip activities, housing and transports helpers
function normalizeParticipants(participants) {
  if (!Array.isArray(participants)) {
    return null;
  }

  const participantIds = [...new Set(participants)];
  if (
    participantIds.some(
      (idUser) => !Number.isSafeInteger(idUser) || idUser <= 0,
    )
  ) {
    return null;
  }

  return participantIds;
}

function validateTripParticipants(idTrip, participantIds, callback) {
  if (participantIds.length === 0) {
    return callback(null, true);
  }

  const placeholders = participantIds.map(() => "?").join(", ");
  db.all(
    `SELECT idUser FROM TripMembers
    WHERE idTrip = ? AND idUser IN (${placeholders})`,
    [idTrip, ...participantIds],
    (err, members) => {
      if (err) {
        return callback(err);
      }

      return callback(null, members.length === participantIds.length);
    },
  );
}

function saveResourceParticipants(
  participantTable,
  participantResourceId,
  resourceId,
  participantIds,
  callback,
) {
  db.run(
    `DELETE FROM ${participantTable}
    WHERE ${participantResourceId} = ?`,
    [resourceId],
    (err) => {
      if (err) {
        return callback(err);
      }

      const insertNext = (index) => {
        if (index >= participantIds.length) {
          return callback(null);
        }

        db.run(
          `INSERT INTO ${participantTable}
          (idUser, ${participantResourceId}) VALUES (?, ?)`,
          [participantIds[index], resourceId],
          (err) => {
            if (err) {
              return callback(err);
            }

            return insertNext(index + 1);
          },
        );
      };

      return insertNext(0);
    },
  );
}

function addResourceParticipants(
  resources,
  idColumn,
  participantTable,
  participantResourceId,
  callback,
) {
  if (resources.length === 0) {
    return callback(null, resources);
  }

  const placeholders = resources.map(() => "?").join(", ");
  db.all(
    `SELECT ${participantResourceId} AS resourceId, idUser
    FROM ${participantTable}
    WHERE ${participantResourceId} IN (${placeholders})`,
    resources.map((resource) => resource[idColumn]),
    (err, participants) => {
      if (err) {
        return callback(err);
      }

      const participantsByResource = new Map();
      participants.forEach(({ resourceId, idUser }) => {
        if (!participantsByResource.has(resourceId)) {
          participantsByResource.set(resourceId, []);
        }
        participantsByResource.get(resourceId).push(idUser);
      });

      resources.forEach((resource) => {
        resource.participants =
          participantsByResource.get(resource[idColumn]) || [];
      });

      return callback(null, resources);
    },
  );
}

function validateResourceSteps(idTrip, stepIds, callback) {
  const uniqueStepIds = [...new Set(stepIds)];
  if (uniqueStepIds.length !== stepIds.length) {
    return callback(null, false);
  }

  const placeholders = uniqueStepIds.map(() => "?").join(", ");
  db.all(
    `SELECT idStep FROM Steps
    WHERE idTrip = ? AND idStep IN (${placeholders})`,
    [idTrip, ...uniqueStepIds],
    (err, steps) => {
      if (err) {
        return callback(err);
      }

      return callback(null, steps.length === uniqueStepIds.length);
    },
  );
}

function removeTripMemberParticipants(idTrip, idUser, callback) {
  const removals = [
    `DELETE FROM HousingParticipants
    WHERE idUser = ? AND idHousing IN (
      SELECT Housing.idHousing FROM Housing
      JOIN Steps ON Steps.idStep = Housing.idStep
      WHERE Steps.idTrip = ?
    )`,
    `DELETE FROM ActivityParticipants
    WHERE idUser = ? AND idActivity IN (
      SELECT Activities.idActivity FROM Activities
      JOIN Steps ON Steps.idStep = Activities.idStep
      WHERE Steps.idTrip = ?
    )`,
    `DELETE FROM TransportParticipants
    WHERE idUser = ? AND idTransport IN (
      SELECT idTransport FROM Transports WHERE idTrip = ?
    )`,
  ];

  const removeNext = (index) => {
    if (index >= removals.length) {
      return callback(null);
    }

    db.run(removals[index], [idUser, idTrip], (err) => {
      if (err) {
        return callback(err);
      }

      return removeNext(index + 1);
    });
  };

  return removeNext(0);
}
