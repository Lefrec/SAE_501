const express = require("express");
const router = express.Router();

router.use(require("./status"));
router.use(require("./auth"));
router.use(require("./users"));
router.use(require("./trips"));
router.use(require("./steps"));
router.use(require("./housing"));
router.use(require("./activities"));
router.use(require("./transports"));
router.use(require("./tasks"));
router.use(require("./messages"));

module.exports = router;
