const db = require("../database/connection");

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

module.exports = { requireAuth, requireTripMember };
