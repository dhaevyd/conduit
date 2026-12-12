// Locked out? Run this on the Docker host:
//   docker exec -it <container> node /app/reset-password.js <username>
// Prints a new temporary password, creates the user if missing, and removes
// that user's passkeys and sessions.
import { randomBytes } from 'node:crypto';
import { findUser, createUser, setPassword, removePasskeys, listUsernames } from './auth.js';

const username = process.argv[2];
if (!username) {
  console.log(`Usage: node reset-password.js <username>\nAccounts: ${listUsernames().join(', ') || '(none)'}`);
  process.exit(1);
}
const password = randomBytes(12).toString('base64url');
const user = findUser(username);
if (user) { await setPassword(user.id, password); removePasskeys(user.id); }
else await createUser(username, password);
console.log(`${user ? 'Reset' : 'Created'} "${username}". Temporary password: ${password}\nChange it on the Settings page after logging in.`);
