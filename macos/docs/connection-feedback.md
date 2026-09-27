# macOS connection feedback

The connection page displays progress after the full-tunnel confirmation dialog:
configuration validation / DNS resolution, extension startup, configuration
delivery, authenticated preflight (for protected routing policies), and network
settings installation. System `Connected` alone is not treated as provider ready.

Failures remain visible on the connection page, including after the system
returns to `Disconnected`. `fetchLastDisconnectError` supplements the failure with
the provider/system error domain and code when macOS supplies one. A more useful
provider failure is not replaced by a generic teardown message. Async validation,
disconnect-error lookup, and configuration delivery are guarded against callbacks
from an earlier connection attempt.

Configuration validation runs off the main thread with a 10-second response
deadline. A 45-second presentation watchdog changes a still-pending attempt to
“连接状态未确认”; it does **not** stop a shared session or claim that routes have
been restored. A subsequent provider-ready response can resolve that uncertainty.
Cancel explicitly requests macOS to stop the session.

The connection and diagnostics pages expose the most recent 150 events collected
by the current window, with timestamps, source labels, copy, and clear controls.
Provider diagnostic events are deduplicated across polls. Clearing the display
does not dismiss the failure. Retrying clears the current failure, not the log
history. These logs are in memory only, not a persistent log file or a full Rust
debug trace. No TOML or packet payload is included; keys are redacted before
events are retained or copied.

## Offline verification

```sh
bash macos/scripts/test-connection-feedback.sh
bash macos/scripts/snapshot-client-ui.sh
HUSHWIRE_SIGNING=unsigned bash macos/scripts/build-system-extension.sh
```

The first command tests the feedback state without a live VPN controller. The
snapshot script compiles the real views against a fixture controller, including
connecting, failed, and unconfirmed states at small and normal window sizes.
Neither command connects a tunnel. The build does not install or activate an
extension.

## Signed-app acceptance (requires an isolated test connection)

- Confirm a full-tunnel start: progress and logs appear immediately; UI remains
  responsive while resolving the server.
- Use an unreachable test server: show the actual handshake timeout and retain
  it after macOS disconnects; do not label the tunnel ready.
- Deny extension/VPN authorization: surface the system error when available.
- Cancel during validation/startup; immediately retry: previous callbacks must
  not replace the new attempt's status.
- Check success, explicit disconnect, unexpected disconnect, and two windows
  observing the same session. A polling timeout must never disconnect the other
  window's session.
- Copy logs and verify that private keys / pre-shared keys do not appear.

These live acceptance cases are separate from offline state tests and snapshots.
