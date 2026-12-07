"use strict";

const crypto = require("crypto");

function fileChecksum(buffer) {
  return crypto.createHash("md5").update(buffer).digest("hex");
}

function weakEtag(buffer) {
  return crypto.createHash("sha1").update(buffer).digest("hex");
}

function strongChecksum(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

module.exports = { fileChecksum, weakEtag, strongChecksum };
