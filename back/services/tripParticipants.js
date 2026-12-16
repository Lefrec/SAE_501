const db = require("../database/connection");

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

module.exports = {
  normalizeParticipants,
  validateTripParticipants,
  saveResourceParticipants,
  addResourceParticipants,
  validateResourceSteps,
  removeTripMemberParticipants,
};
