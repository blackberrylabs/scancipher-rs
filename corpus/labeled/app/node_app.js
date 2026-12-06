const crypto = require("crypto");
const digest = crypto.createHash("md5").update(input).digest("hex");
const session = crypto.createCipheriv("rc4", key, iv);
const ratio = Math.random();
