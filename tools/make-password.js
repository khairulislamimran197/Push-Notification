// Usage: npm run make-password -- "your-strong-password"
// Prints a value for the ADMIN_PASSWORD_HASH environment variable.
const crypto = require("crypto");
const pw = process.argv[2];
if (!pw || pw.length < 12) {
  console.error('Give a password of at least 12 characters: npm run make-password -- "my-long-password"');
  process.exit(1);
}
const salt = crypto.randomBytes(16);
const hash = crypto.scryptSync(pw, salt, 64);
console.log(`${salt.toString("base64")}:${hash.toString("base64")}`);
