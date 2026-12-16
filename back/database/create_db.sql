-- Travel planning database schema for SQLite3
-- Execute this file with: Get-Content .\create_db.sql | sqlite3.exe .\trip.db
--
-- Foreign-key enforcement is enabled for the connection executing this script.
-- Applications must also enable PRAGMA foreign_keys = ON on every connection.

PRAGMA foreign_keys = ON;

BEGIN TRANSACTION;

-- USERS
CREATE TABLE Users (
    idUser INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    passwordHash TEXT NOT NULL
);

-- TRIPS
CREATE TABLE Trips (
    idTrip INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    dateBegin TEXT,
    dateEnd TEXT,
    CHECK (
        dateEnd IS NULL
        OR dateBegin IS NULL
        OR dateEnd >= dateBegin
    )
);

-- STEPS (DESTINATIONS)
CREATE TABLE Steps (
    idStep INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    dateBegin TEXT,
    dateEnd TEXT,
    lat REAL NOT NULL,
    lon REAL NOT NULL,
    position INTEGER NOT NULL,
    idTrip INTEGER NOT NULL,

    FOREIGN KEY (idTrip)
        REFERENCES Trips(idTrip)
        ON DELETE CASCADE,

    UNIQUE (idTrip, position),
    UNIQUE (idStep, idTrip),

    CHECK (lat BETWEEN -90 AND 90),
    CHECK (lon BETWEEN -180 AND 180),
    CHECK (
        dateEnd IS NULL
        OR dateBegin IS NULL
        OR dateEnd >= dateBegin
    )
);

-- TRANSPORTS: connect two destinations in the same trip
CREATE TABLE Transports (
    idTransport INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT CHECK (type IN ('CAR', 'TRAIN', 'PLANE', 'BUS', 'BOAT', 'BIKE', 'OTHER')),
    priceCents INTEGER
        CHECK (priceCents IS NULL OR priceCents >= 0),
    dateTimeBegin TEXT,
    dateTimeEnd TEXT,
    idTrip INTEGER NOT NULL,
    fromStepId INTEGER NOT NULL,
    toStepId INTEGER NOT NULL,

    FOREIGN KEY (fromStepId, idTrip)
        REFERENCES Steps(idStep, idTrip)
        ON DELETE CASCADE,

    FOREIGN KEY (toStepId, idTrip)
        REFERENCES Steps(idStep, idTrip)
        ON DELETE CASCADE,

    CHECK (fromStepId <> toStepId),
    CHECK (
        dateTimeEnd IS NULL
        OR dateTimeBegin IS NULL
        OR dateTimeEnd >= dateTimeBegin
    )
);

-- ACTIVITIES
CREATE TABLE Activities (
    idActivity INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT CHECK (type IN ('RESTAURANT', 'MUSEUM', 'HISTORIC SITE', 'ZOO', 'OTHER')),
    priceCents INTEGER
        CHECK (priceCents IS NULL OR priceCents >= 0),
    dateTime TEXT,
    idStep INTEGER NOT NULL,

    FOREIGN KEY (idStep)
        REFERENCES Steps(idStep)
        ON DELETE CASCADE
);

-- HOUSING
CREATE TABLE Housing (
    idHousing INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT CHECK (type IN ('HOTEL', 'HOSTEL', 'AIRBNB', 'LOCAL', 'OTHER')),
    priceCents INTEGER
        CHECK (priceCents IS NULL OR priceCents >= 0),
    dateTimeBegin TEXT,
    dateTimeEnd TEXT,
    idStep INTEGER NOT NULL,

    FOREIGN KEY (idStep)
        REFERENCES Steps(idStep)
        ON DELETE CASCADE,

    CHECK (
        dateTimeEnd IS NULL
        OR dateTimeBegin IS NULL
        OR dateTimeEnd >= dateTimeBegin
    )
);

-- TASKS
CREATE TABLE Tasks (
    idTask INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    content TEXT,
    completed INTEGER NOT NULL DEFAULT 0
        CHECK (completed IN (0, 1)),
    idTrip INTEGER NOT NULL,

    FOREIGN KEY (idTrip)
        REFERENCES Trips(idTrip)
        ON DELETE CASCADE
);

-- MESSAGES
CREATE TABLE Messages (
    idMessage INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL,
    idUser INTEGER NOT NULL,
    idTrip INTEGER NOT NULL,

    FOREIGN KEY (idUser)
        REFERENCES Users(idUser)
        ON DELETE CASCADE,

    FOREIGN KEY (idTrip)
        REFERENCES Trips(idTrip)
        ON DELETE CASCADE
);

-- TRIP MEMBERS
CREATE TABLE TripMembers (
    idUser INTEGER NOT NULL,
    idTrip INTEGER NOT NULL,
    owner INTEGER NOT NULL DEFAULT 0
        CHECK (owner IN (0, 1)),

    PRIMARY KEY (idUser, idTrip),

    FOREIGN KEY (idUser)
        REFERENCES Users(idUser)
        ON DELETE CASCADE,

    FOREIGN KEY (idTrip)
        REFERENCES Trips(idTrip)
        ON DELETE CASCADE
);

-- At most one owner per trip.
-- The application must ensure that every trip has an owner.
CREATE UNIQUE INDEX one_owner_per_trip
ON TripMembers(idTrip)
WHERE owner = 1;

-- TRIP INVITATIONS
CREATE TABLE TripInvitations (
    idInvitation INTEGER PRIMARY KEY AUTOINCREMENT,
    idTrip INTEGER NOT NULL,
    createdBy INTEGER NOT NULL,
    tokenHash TEXT NOT NULL UNIQUE,
    createdAt TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expiresAt TEXT NOT NULL,
    revokedAt TEXT,

    FOREIGN KEY (idTrip)
        REFERENCES Trips(idTrip)
        ON DELETE CASCADE,

    FOREIGN KEY (createdBy)
        REFERENCES Users(idUser)
        ON DELETE CASCADE
);

-- TRANSPORT PARTICIPANTS
CREATE TABLE TransportParticipants (
    idUser INTEGER NOT NULL,
    idTransport INTEGER NOT NULL,

    PRIMARY KEY (idUser, idTransport),

    FOREIGN KEY (idUser)
        REFERENCES Users(idUser)
        ON DELETE CASCADE,

    FOREIGN KEY (idTransport)
        REFERENCES Transports(idTransport)
        ON DELETE CASCADE
);

-- ACTIVITY PARTICIPANTS
CREATE TABLE ActivityParticipants (
    idUser INTEGER NOT NULL,
    idActivity INTEGER NOT NULL,

    PRIMARY KEY (idUser, idActivity),

    FOREIGN KEY (idUser)
        REFERENCES Users(idUser)
        ON DELETE CASCADE,

    FOREIGN KEY (idActivity)
        REFERENCES Activities(idActivity)
        ON DELETE CASCADE
);

-- HOUSING PARTICIPANTS
CREATE TABLE HousingParticipants (
    idUser INTEGER NOT NULL,
    idHousing INTEGER NOT NULL,

    PRIMARY KEY (idUser, idHousing),

    FOREIGN KEY (idUser)
        REFERENCES Users(idUser)
        ON DELETE CASCADE,

    FOREIGN KEY (idHousing)
        REFERENCES Housing(idHousing)
        ON DELETE CASCADE
);

-- INDEXES
CREATE INDEX idx_steps_trip
ON Steps(idTrip);

CREATE INDEX idx_transports_from
ON Transports(fromStepId, idTrip);

CREATE INDEX idx_transports_to
ON Transports(toStepId, idTrip);

CREATE INDEX idx_transports_trip
ON Transports(idTrip);

CREATE INDEX idx_activities_step
ON Activities(idStep);

CREATE INDEX idx_housing_step
ON Housing(idStep);

CREATE INDEX idx_tasks_trip
ON Tasks(idTrip);

CREATE INDEX idx_messages_trip
ON Messages(idTrip);

CREATE INDEX idx_messages_user
ON Messages(idUser);

CREATE INDEX idx_tripmembers_trip
ON TripMembers(idTrip);

CREATE INDEX idx_trip_invitations_trip
ON TripInvitations(idTrip);

CREATE INDEX idx_transportparticipants_transport
ON TransportParticipants(idTransport);

CREATE INDEX idx_activityparticipants_activity
ON ActivityParticipants(idActivity);

CREATE INDEX idx_housingparticipants_housing
ON HousingParticipants(idHousing);

COMMIT;
