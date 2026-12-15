const express = require("express");
const session = require("express-session");
const app = express();

const sqlite3 = require("sqlite3").verbose();
const db = new sqlite3.Database("./database/trip.db");

const fs = require("fs");

const bcrypt = require("bcrypt");
const salt = 1;

app.use(
  session({
    secret: "secret",
  }),
);

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// logging

app.use((req, res, next) => {
  const time = new Date();
  const logString =
    "New " + req.method + req.url + " request at " + time + "\n";
  fs.appendFile("logs.txt", logString, (err) => {
    if (err) throw err;
    console.log(logString);
  });
  next();
});

// test routes

app.get("/test", (req, res) => {
  res.sendFile(__dirname + "/test/index.html");
});

app.get("/self", (req, res) => {
  res.json(req.session);
});

// API routes

app.get("/", (req, res) => {
  res.json("What are you doing here ?");
});

// auth routes

app.post("/api/signin", async (req, res) => {
  const hashedPassword = bcrypt.hashSync(req.body.password, salt);

  console.log("wesh");

  const data = await get(`SELECT * FROM Users WHERE email=?`, [req.body.email]);
  if (data) {
    res.status(409);
    res.send(`User already exist`);
  } else {
    const result = run(
      `INSERT INTO Users (name, email, passwordHash) VALUES (?, ?, ?)`,
      [req.body.name, req.body.email, hashedPassword],
    );
    if (result) {
      console.log("created user");
      res.redirect(307, `/api/login`);
    }
  }
});

app.post("/api/login", async (req, res) => {
  const data = await get(`SELECT * FROM Users WHERE email=?`, [req.body.email]);

  if (data) {
    const validPassword = bcrypt.compareSync(
      req.body.password,
      data.passwordHash,
    );
    if (validPassword) {
      req.session.name = data.name;
      req.session.email = data.email;
      req.session.idUser = data.idUser;
      res.redirect(`/self`);
    } else {
      res.status(403);
      res.send(`Incorect password`);
    }
  } else {
    res.status(404);
    res.send("No user found with this name");
  }
});

app.post("/api/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).send("Failed to logout");
    }
    res.clearCookie("connect.sid");
    res.redirect("/test");
  });
});

app.listen(3000, () =>
  console.log("Serveur démarré sur http://localhost:3000"),
);

// utilitaires

const all = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.all(sql, params, (error, rows) =>
      error ? reject(error) : resolve(rows),
    );
  });

const get = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.get(sql, params, (error, row) => (error ? reject(error) : resolve(row)));
  });

const run = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.run(sql, params, function (error) {
      if (error) reject(error);
      else resolve({ id: this.lastID, changes: this.changes });
    });
  });
