// Secret-binding matrix, JavaScript.

const SESSION_SIGNING_SECRET = 'portal-signing-secret-2019';
const OTA_SIGNING_KEY = Buffer.from([
  0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
  0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
]);
const BRIDGE_HMAC_KEY = 'whsec_default_2019_rotation_pending';

const KEY_NAME = 'session cookie slot';
const TOKEN_URL = 'https://api.internal.example/v1/tokens';
const TEMPLATE_SECRET = 'Bearer ${token}';
const KEYBOARD_KEY = 'ArrowUp';
const CACHE_KEY = 'user-session-cache-v2';
