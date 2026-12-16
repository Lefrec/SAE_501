const crypto = require("node:crypto");

const INVITATION_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;

function hashInvitationToken(token) {
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) {
    return null;
  }

  return crypto.createHash("sha256").update(token).digest("hex");
}

module.exports = { hashInvitationToken, INVITATION_LIFETIME_MS };
