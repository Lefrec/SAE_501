

const express = require("express");
const router = express.Router();

// API routes
router.get("/api/status", (req, res) => {
  res.json({
    status: "Running",
    timestamp: new Date().toISOString(),
  });
});

module.exports = router;
