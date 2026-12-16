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

// Helper
function hashInvitationToken(token) {
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) {
    return null;
  }

  return crypto.createHash("sha256").update(token).digest("hex");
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
