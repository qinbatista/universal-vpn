# Structure

The five protocol folders own public inbound.json templates. runtime/configuration.py renders one Xray and one sing-box configuration from the independent private owner. runtime/supervisor.py owns two child processes inside the single Compose vpn service. tools/ owns preparation, private backups, explicit Linux cutover and authorized native client automation. The testing Skill owns synthetic contracts and real acceptance boundaries. Private inputs and output reports stay in private/ or deployment-native owners, never the source map.

The optional `runtime/meter/` supervisor, host administrator and read-only log query share the existing renderer. The default Compose entry point stays with `runtime/supervisor.py`.

The native manager in `runtime/native/` runs the metered cores and publishes sample deltas on tmpfs. It starts the optional local node API only when its dedicated socket directory is mounted. The API and CLI use the same registry writer. Apple workflow generation belongs in `tools/node_shortcuts.py`.
