const crypto = require("node:crypto");

function checksum(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

module.exports = { checksum };
