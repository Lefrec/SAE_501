const express = require("express");
const session = require("express-session");
const app = express();

const sqlite3 = require("sqlite3").verbose();
const db = new sqlite3.Database("new_recettes.db");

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

// API routes

app.get("/", (req, res) => {
  res.json("Hello");
});

// auth routes

app.post("/api/signin", async (req, res) => {
  const hashedPassword = bcrypt.hashSync(req.body.password, salt);

  const data = await get(`SELECT * FROM Users WHERE name=?`, [req.body.name]);
  if (data) {
    res.status(409);
    res.send(`User already exist`);
  } else {
    const result = run(`INSERT INTO Users (name, passwordHash) VALUES (?, ?)`, [
      req.body.name,
      hashedPassword,
    ]);
    if (result) {
      console.log("created user");
      res.redirect(307, `/api/login`);
    }
  }
});

app.post("/api/login", async (req, res) => {
  const data = await get(`SELECT * FROM Users WHERE name=?`, [req.body.name]);

  if (data) {
    const validPassword = bcrypt.compareSync(
      req.body.password,
      data.passwordHash,
    );
    if (validPassword) {
      req.session.name = data.name;
      req.session.user_id = data.idUser;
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
    res.redirect("/");
  });
});

app.listen(3000, () =>
  console.log("Serveur démarré sur http://localhost:3000"),
);
