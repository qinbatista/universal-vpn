# Optional account metering

`runtime/meter/` is an opt-in alternative supervisor for the same five ports. It shares `runtime/configuration.py` and the public protocol templates. The original credential for each port maps to its default ID. A shared credential gives one combined total.

## Build and runtime

- Use a fresh private build directory outside the Docker context with separate Go module and build caches. Run `sh runtime/meter/build.sh "$stats_dir"` and `sh runtime/meter/audit/build.sh "$audit_dir"` with two existing, empty output directories. The Linux ARM64 build uses Go 1.26.12, Python 3, sing-box v1.14.4 and Xray v1.260327.0. The second build applies local Go overlays to copies of the pinned sources.
- The service expects `readstats` from the first build beside `service.py` and both cores from the second build under `audit/`. Keep binaries, module trees, source copies, generated overlays and runtime state outside Git. The supervisor checks heartbeat messages from both instrumented cores.
- Deployment supplies the read-only code under `/opt/vpn-meter`, existing secrets and certificates, a private account registry under `/run/vpn-accounts`, private runtime tmpfs under `/run/dockervpn` and separate writable usage and journal directories. Provide time zone data for `America/Los_Angeles`. Preserve the existing ledger and registry during upgrades.
- The optional entry point is `python -B /opt/vpn-meter/service.py` with `check`, `serve` or `health`. On a metered installation run `docker exec universal-vpn python -B /opt/vpn-meter/service.py health`. Never start a second supervisor against the same data.

## Private data

The host administrator reads one JSON request from standard input. `admin.py` provides report, watch, add and link actions. Treat link responses as credentials. Keep the host renderer beside the meter directory and allow only the authorized operator to invoke the host commands. A registry update validates both cores and reloads the affected core.

The ledger under `/var/lib/dockervpn` owns totals. Local core counters are sampled about every two seconds. Daily detail rolls over with the local month. Monthly totals remain by default. Account credentials live separately.

The optional supervisor enables destination recording. Inform users before deployment. Restrict the journal directory to the owner (0700) and keep `/var/log/universal-vpn/access.sqlite3` and its sidecars private. The journal retains current-month TCP and UDP metadata by account and minute. IP-only destinations cannot establish a website or a page visit. Bytes may differ from core totals. Inspect the lost event counter for gaps.

On the private host, `log_query.py` takes one JSON request from standard input and opens the database read-only. Modes are `sites`, `top` and `latest`. Filter with `id`, `name`, `port`, `target`, `remote_port`, `protocol` or `period`. Keep results and private deployment parameters out of Git and ordinary backups.
