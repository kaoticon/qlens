// Grant a recovery service access to an encrypted backup without copying the data.
const crypto = require("node:crypto");

function wrapBackupKey(dataKey, recoveryPublicKey) {
  if (!Buffer.isBuffer(dataKey) || dataKey.length !== 32) {
    throw new Error("Expected a 256-bit backup key");
  }
  return crypto.publicEncrypt(
    {
      key: recoveryPublicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    dataKey,
  );
}

module.exports = { wrapBackupKey };
