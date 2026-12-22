# Optional account metering

`runtime/meter/` is an opt-in alternative supervisor for the same five ports. It shares `runtime/configuration.py` and the public protocol templates. Registry schema 1 maps the original credential for each port to its default ID. Schema 2 accepts only explicit account rows. Keep schema 2 on every later write. A port with no account binds to container loopback, has no client entries and still supports local health checks. The first registration restores the configured listener for that port. A shared credential gives one combined total.

## Build and runtime

- Use a fresh private build directory outside the Docker context with separate Go module and build caches. Run `sh runtime/meter/build.sh "$stats_dir"` and `sh runtime/meter/audit/build.sh "$audit_dir"` with two existing, empty output directories. The Linux ARM64 build uses Go 1.26.12, Python 3, sing-box v1.14.4 and Xray v1.260327.0. The second build applies local Go overlays to copies of the pinned sources.
- The service expects `readstats` from the first build beside `service.py` and both cores from the second build under `audit/`. Keep binaries, module trees, source copies, generated overlays and runtime state outside Git. The supervisor checks heartbeat messages from both instrumented cores.
- Deployment supplies the read-only code under `/opt/vpn-meter`, existing secrets and certificates, a private account registry under `/run/vpn-accounts`, private runtime tmpfs under `/run/dockervpn` and separate writable usage and journal directories. Provide time zone data for `America/Los_Angeles`. Preserve the existing ledger and registry during upgrades.
- The optional entry point is `python -B /opt/vpn-meter/service.py` with `check`, `serve` or `health`. On a metered installation run `docker exec universal-vpn python -B /opt/vpn-meter/service.py health`. Never start a second supervisor against the same data.

## Private data

The host administrator reads one JSON request from standard input. `admin.py` provides report, watch, add and link actions. Treat link responses as credentials. Keep the host renderer beside the meter directory and allow only the authorized operator to invoke the host commands. A registry update validates both cores and reloads the affected core.

For an authorized reset, validate schema 2 with both cores first. Serialize changes under the account writer lock and stop metering before replacing the ledger. Preserve the gateway, certificates, API key and transport settings. Rotate retired login fields in the private template owner. Keep the empty registry revision distinct. Preserve prior counts and the account ID, port and name mapping in owner-only history without credentials. Start a fresh usage ledger and peak store together. Check the active IDs, first provision and inactive listeners in an isolated service. Leave the live registry empty when the requested outcome is a reset.

The ledger under `/var/lib/dockervpn` owns totals. Local core counters are sampled about every two seconds. Daily detail rolls over with the local month. Monthly totals remain by default. Account credentials live separately.

The optional supervisor enables destination recording. Inform users before deployment. Restrict the journal directory to the owner (0700) and keep `/var/log/universal-vpn/access.sqlite3` and its sidecars private. The journal retains current-month TCP and UDP metadata by account and minute. IP-only destinations cannot establish a website or a page visit. Bytes may differ from core totals. Inspect the lost event counter for gaps.

On the private host, `log_query.py` takes one JSON request from standard input and opens the database read-only. Modes are `sites`, `top` and `latest`. Filter with `id`, `name`, `port`, `target`, `remote_port`, `protocol` or `period`. When accounts are retired, place their IDs alone in an owner-only JSON array named `access.retired.json` next to the journal. Preserve earlier retired IDs. The query omits them from the account list, aggregate counts and details. Normal journal expiration still applies. Keep results and private deployment parameters out of Git and ordinary backups.
