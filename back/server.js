const express = require("express");
const session = require("express-session");
const cors = require("cors");
const app = express();

const PORT = 3000;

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

app.use(require("./routes"));

app.listen(PORT, () =>
  console.log(`Serveur démarré sur http://localhost:${PORT}`),
);
