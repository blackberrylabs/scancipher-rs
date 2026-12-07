"""Secret-binding matrix, Python: strong-name low-entropy secrets
(expect) and the shapes that are not secrets (clean)."""

import os

SESSION_SIGNING_SECRET = "portal-signing-secret-2019"
RESET_HMAC_KEY = b"reset-key-2021-rotate"
COLUMN_KEY = bytes([0x6d, 0x61, 0x69, 0x6e, 0x2d, 0x63, 0x6f, 0x6c,
                    0x75, 0x6d, 0x6e, 0x2d, 0x6b, 0x65, 0x79])
API_CLIENT_TOKEN = "tok_live_7742aa91"
ARCHIVE_PASSWORD = "archive-room-passphrase"

DB_PASSWORD = os.environ["DB_PASSWORD"]
KEY_ID = "latest-user-key-id"
PUBLIC_KEY_PATH = "keys/server-public.pub"
SAMPLE_SECRET = "changeme"
DOCS_SECRET = "The quick brown fox jumps over the lazy dog."
LABEL_KEY = "controller-revision-hash"
