# Node API and iPhone Shortcuts

## Deployment

This option uses the native Linux manager in `runtime/native/main.cpp` with the [metered deployment](meter.md). Keep the original five listeners and one supervisor. Provide the normal private mounts and a renderer that validates both native configurations before activation. The default unmetered Compose image does not provide this API.

1. Install `runtime/meter/` under the read-only `/opt/vpn-meter` mount. Use `python3 -m pip install --require-hashes --only-binary=:all: --target api_packages -r requirements-api.txt` in that directory before mounting. Put the same packages on the test Python path. Keep Python packages and the native binaries outside Git.
2. Use one private, writable `/run/vpn-accounts` mount shared with the existing host administrator. Generate a random 32-byte token, represented by 64 lowercase hex characters. Store the SHA-256 hex digest of those ASCII characters as the sole `sha256` field of a private JSON file named `node-api.json` beside `accounts.json` (0600). Rotate by replacing the digest and client key together.
3. Mount an owner-only shared directory at `/run/vpn-api` to opt in. Route only `/universal-vpn/v1/*` from the trusted HTTPS origin to its `nodes.sock` Unix socket. Keep response caching disabled, limit bodies to 4 KiB and allow at least 45 seconds for activation. Never expose the Docker socket or log authorization headers, requests, responses or import URLs.
4. Use `/manager check` and `/manager health`. Confirm an unauthenticated request returns 401, the configured key lists five ports, and the original HTTPS routes still work. Test node creation, QR decoding and traffic on an isolated account registry.

## Optional PDF runtime

On Alpine ARM64 with CPython 3.12, install the renderer next to `node_api.py`. Run `python3 -m pip install --require-hashes --only-binary=:all: --no-compile --target report_packages -r requirements-report.txt` before mounting the release read-only. Keep the packages outside source control. Copy the following two files from [the Android font release](https://github.com/aosp-mirror/platform_frameworks_base/tree/android-4.4.4_r1/data/fonts) into `report_packages` after checking their SHA-256 digests.

| File | SHA-256 |
|---|---|
| `DroidSansFallback.ttf` | `05d71b179ef97b82cf1bb91cef290c600a510f77f39b4964359e3ef88378c79d` |
| `NOTICE` | `38751245389e1e23f73e6f5384b5cbe7fa972cc4410c5adc9c04b082a0b9561a` |

Authenticated `GET usage.pdf` returns an inline `application/pdf` document with `Cache-Control: no-store`. The renderer receives only the sample time and formatted cells over standard input. It returns PDF bytes on standard output and exits. The API serializes renders and enforces a timeout. Keep ordinary usage, account and peak records in their existing owners.

## iPhone

Run `python3 -B tools/node_shortcuts.py https://vpn.example.com --work TASK_CACHE --output PRIVATE_DIRECTORY` on a Mac with two existing directories. Apple receives key-free workflows during signing. Store the exact token with no newline in iCloud Drive under `Shortcuts/Universal VPN/api-key.txt`. Add the signed workflows once on a device with Shortcuts iCloud Sync enabled. On first use, grant access to this file and the expected HTTPS host. Keep the key private. The QR code and clipboard link each grant use of that specific account.

Add `--report-only` to sign the portrait viewer separately. It uses the same key file and sends the HTTPS response straight to Quick Look without saving the report, updating the clipboard or opening a public link. An existing text shortcut automatically uses the compact API summary.

## JSON contract

Send `Authorization: Bearer TOKEN` on every request. The paths below are relative to `/universal-vpn/v1/`. Successful JSON responses omit `error`. Failures include a nonempty operator-safe `error` message. Keep the key absent on success because the installed Shortcuts can treat empty text as a value, display a blank dialog and exit before the picker or result.

- `GET ports` returns `choices` for the picker and structured `ports`.
- `POST nodes` takes a JSON object such as `{"name":"Travel","port":7002}`. The port can also be an exact picker label. Names are normalized to NFC, 1–48 characters with no control characters or outer whitespace. The default display name is reserved. A new node returns 201 after both the revision and ID are active. A retry returns 200 with the same identity. The affected core reload can briefly reconnect existing clients on its ports. A busy writer returns 409. Retry uncertain results using the original pair.
- The shortcut copies `node.uri` locally. The `qr_png_base64` image encodes that exact URI. The fragment, `node.name` and `shadowrocket.title` share a public port title. Keep the submitted name in the private registry and administrator usage report. To preserve original client titles, optionally store a JSON object mapping decimal port strings to approved public titles in `/run/vpn-accounts/node-titles.json` (0600). Missing entries use the technical protocol name. Keep this file outside Git.
- Accounts on one port share a public title. Bind credentials and statistics to the immutable account ID. Test two names per port and verify the decoded links select different credentials, even when they have identical titles. Hysteria2 uses Shadowrocket's `peer` for the TLS name and preserves the shared Salamander transport settings on port 7001. Other protocols keep their own transport and TLS options.
- `shadowrocket` contains the connection fields with a string port and the matching `title` last. It omits device-specific profile IDs, timestamps and performance fields. Use the URI for import. `clipboard_json` remains a serialized copy of `node` for existing API clients. Reimport the create shortcut to update older copies that read `clipboard_json`.
- Both viewers sort by descending `retained_total` in bytes before rounding. Break ties by ascending port and preserve the existing order within tied ports. Preserve account order in JSON. The compact `summary` pairs each name and its upload, download and combined totals with a second line of peaks and the port. The PDF repeats the overview and column headers on each page, with the name on the left and port on the right.
- The first data row uses `overview`. Sum the filtered accounts' `retained_up`, `retained_down` and `retained_total` in bytes before rounding. Take the largest observed `peak_up_bytes_per_second` and `peak_down_bytes_per_second` separately. They may belong to different accounts and times. Keep period `total` separate.
- Each column starts at decimal MB or MB/s and scales independently when its largest rounded value reaches 1000. Use whole numbers, `<1` for positive values below the unit and a dash for unavailable peaks. For whole amounts in the same unit, allocate a spare unit to the larger fractional remainder so the displayed upload and download add up to the rounded row total.
- The single API worker tracks the highest observed interval averages per account ID in `/var/lib/dockervpn/peaks.json` next to the usage ledger. The background sampler and usage requests share a lock and atomically save improvements to this private file. `peaks_since` records the first valid window. `peak_up_bytes_per_second` and `peak_down_bytes_per_second` persist independently of period filters and restarts. Older totals cannot reconstruct earlier peaks. Verify that peaks persist without a query, through idle periods and across different accounts using the same port.
- `GET usage` accepts optional `id` and `period` (YYYY-MM or current-month YYYY-MM-DD) filters. Each row includes period `up`, `down`, `total` in bytes, `retained_up`, `retained_down`, `retained_total` across retained months and the latest `up_bytes_per_second` and `down_bytes_per_second`. The native ledger commits totals across restarts. The current rate is transient, averaged over `interval_seconds` (normally about two seconds). A null rate means warming up or recovering. Unhealthy or stale snapshots return 503. Use the sample time and zone when polling. Usage responses exclude links and destination records.
