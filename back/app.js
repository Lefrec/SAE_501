const express = require("express");
const app = express();

app.get("/", (req, res) => {
  res.send("Salut");
});

app.listen(3000, () =>
  console.log("Serveur démarré sur http://localhost:3000"),
);
