# Node API and iPhone Shortcuts

## Deployment

This option uses the native Linux manager in `runtime/native/main.cpp` with the [metered deployment](meter.md). Keep the original five listeners and one supervisor. Provide the normal private mounts and a renderer that validates both native configurations before activation. The default unmetered Compose image does not provide this API.

1. Install `runtime/meter/` under the read-only `/opt/vpn-meter` mount. Use `python3 -m pip install --require-hashes --only-binary=:all: --target api_packages -r requirements-api.txt` in that directory before mounting. Put the same packages on the test Python path. Keep Python packages and the native binaries outside Git.
2. Use one private, writable `/run/vpn-accounts` mount shared with the existing host administrator. Generate a random 32-byte token, represented by 64 lowercase hex characters. Store the SHA-256 hex digest of those ASCII characters as the sole `sha256` field of a private JSON file named `node-api.json` beside `accounts.json` (0600). Rotate by replacing the digest and client key together.
3. Mount an owner-only shared directory at `/run/vpn-api` to opt in. Route only `/universal-vpn/v1/*` from the trusted HTTPS origin to its `nodes.sock` Unix socket. Keep response caching disabled, limit bodies to 4 KiB and allow at least 45 seconds for activation. Never expose the Docker socket or log authorization headers, requests, responses or import URLs.
4. Use `/manager check` and `/manager health`. Confirm an unauthenticated request returns 401, the configured key lists five ports, and the original HTTPS routes still work. Test node creation, QR decoding and traffic on an isolated account registry.

## iPhone

Run `python3 -B tools/node_shortcuts.py https://vpn.example.com --work TASK_CACHE --output PRIVATE_DIRECTORY` on a Mac with two existing directories. Apple receives key-free workflows during signing. Store the exact token with no newline in iCloud Drive under `Shortcuts/Universal VPN/api-key.txt`. Add the signed workflows once on a device with Shortcuts iCloud Sync enabled. On first use, grant access to this file and the expected HTTPS host. Keep the key private. The QR code and clipboard link each grant use of that specific account.

## JSON contract

Send `Authorization: Bearer TOKEN` on every request. The paths below are relative to `/universal-vpn/v1/`. Successful JSON responses omit `error`. Failures include a nonempty operator-safe `error` message. Keep the key absent on success because the installed Shortcuts can treat empty text as a value, display a blank dialog and exit before the picker or result.

- `GET ports` returns `choices` for the picker and structured `ports`.
- `POST nodes` takes a JSON object such as `{"name":"Travel","port":7002}`. The port can also be an exact picker label. Names are normalized to NFC, 1–48 characters with no control characters or outer whitespace. The default display name is reserved. A new node returns 201 after both the revision and ID are active. A retry returns 200 with the same identity. The affected core reload can briefly reconnect existing clients on its ports. A busy writer returns 409. Retry uncertain results using the original pair.
- The shortcut copies `node.uri` locally. The `qr_png_base64` image encodes that exact URI. The fragment contains only the percent-encoded display name. Hysteria2 uses Shadowrocket's `peer` for the TLS name and preserves Salamander parameters on port 7001. Other protocols keep their own transport and TLS options. Reimport the create shortcut to update older copies that read `clipboard_json`.
- `shadowrocket` contains the connection fields with a string port and the matching `title` last. It omits device-specific profile IDs, timestamps and measured performance. Use the URI for import. `clipboard_json` remains a serialized copy of `node` for existing API clients.
- `GET usage` accepts optional `id` and `period` (YYYY-MM or current-month YYYY-MM-DD) filters. Each row includes period `up`, `down`, `total` in bytes, `retained_up`, `retained_down`, `retained_total` across retained months and the latest `up_bytes_per_second` and `down_bytes_per_second`. The native ledger commits totals across restarts. The current rate is transient, averaged over `interval_seconds` (normally about two seconds). A null rate means warming up or recovering. Unhealthy or stale snapshots return 503. Use the sample time and zone when polling. Usage responses exclude links and destination records.
