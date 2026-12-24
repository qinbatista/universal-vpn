---
name: testing-skill
description: Focused universal-vpn rendering, isolation, lifecycle and native China client verification.
---
# universal-vpn testing

For a regression, identify the first failing layer among rendering, native validation, container health and the affected client. Record the failing layer without including a private profile or import link.

Keep test output and temporary fixtures in the caller's task Cache. Never use production credentials in maintained fixtures.

| Purpose | Level | Relative owner / runner |
|---|---|---|
| Five public templates render into exactly five distinct inbounds with secrets kept separate | 1 | `.agents/skills/testing-skill/tests/test_contracts.py`; Python unittest |
| A failed stop restores the previous restart policy and running owner | 1 | Same contract suite; isolated mocked Docker failure boundary |
| Key validation, idempotent activation, QR and clipboard, rates and Shortcut actions | 1 | `tests/test_nodes.py` with the optional API packages on the Python path |
| Both real cores accept generated configuration | 2 | `runtime/supervisor.py check` in the built container |
| A real core exit ends its peer and the complete container | 2 | `runtime/supervisor.py serve/health`; task-owned network-disabled container through native Docker APIs |
| Current one-container endpoints authenticate and carry real traffic from China; client names use measured medians | 2 | `tools/shadowrocket_client.py` on the authorized macOS client |

Read the relevant contract and update an existing purpose before adding a duplicate. Use generated test secrets only in task Cache, and read back actual runtime/client identity. Full image construction and China download measurements run when deployment or user scope requires them.

For the lifecycle boundary, start one uniquely owned test container without published ports, wait for health, terminate its sing-box child identified by its own children.json, and verify Docker reports exit 1 with no running container. Remove only that test container. Never inject a fault into the production service for this check.

## Optional metering

From the repository root, set `VPN_TEMPLATE_DIR` to the absolute repository root and `TMPDIR` to an empty task Cache directory. Run `python3 -B -m unittest discover -s runtime/meter`. The synthetic tests cover per-port credentials, account links, rejected changes, counter restarts, query filters, private file permissions and calendar rollover. Set `DVPN_TEST_CACHE` to the task directory for the original contract suite.

For an explicit-account reset, test schema 1 compatibility, a persistent empty schema 2 registry, fresh credentials on name reuse, and retired IDs excluded from all local log views without erasing history. In a network-disabled instance check zero-account startup, the empty PDF, activation on all five ports and independent identities on a shared port. On the live system check the requested final state without adding test users.

For deployed metering use the [meter health command](../../../skills/ai-index/meter.md). A read-only report must exclude credential fields. Keep destination results private. A change to the core hooks requires isolated TCP and UDP transfers with two test accounts per port.

## Node API integration

For creation, verify that the final two actions copy only the local URI and stop with the QR image. Trace both the returned output and the standalone Respond field to the decoded PNG. Exclude interactive Quick Look from the create path. On a phone, check that sharing or dismissing the result leaves no workflow in progress.

For the optional PDF viewer, set `DVPN_REPORT_PACKAGES` to the directory containing `DroidSansFallback.ttf`. Run the contract suite with ReportLab and pypdf on the test host. Fit 32 single-line accounts on a 390-point page. Keep wrapped names with their figures. Check the exact height at zero, six and 33 accounts, with no unused rows after the last account. Compare the seven columns with the VPN usage API, including independent MB or GB scales and peaks on a shared port.

Verify unauthenticated rejection, inline PDF content, no-store responses and embedded Chinese text. Exercise repeated requests on the target architecture. Confirm no report files or renderer processes remain and the Shortcut sends the download directly to Quick Look. Check the compact text output separately on narrow screens.

Run the [API checks](../../../skills/ai-index/nodes.md) in a private test deployment with generated credentials. For each choice, repeat the request and check that decoding the PNG yields the exact clipboard URI. Compare its credentials, TLS name, port and final display name with the JSON profile and active account. Exercise HTTPS and UDP with two accounts per port for core changes. Verify idle rates, restart persistence, service health and rejected mutations without printing credentials. Never stop a production core to test lifecycle behavior.

Run tests/test_node_tls.py with the node suite. Validate SNI, Host, API paths, certificate renewal and fallback during an incomplete rotation. Exercise the TLS transport in an isolated network namespace using a synthetic certificate. Keep public authentication challenges distinct from real authorized device tests.
