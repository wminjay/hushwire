# Temporary network loss regression

Build 4 supersedes the unlimited iOS recovery behavior discussed below.
See [DNS startup hang and bounded recovery](dns-startup-and-fail-open.md)
for the 2026-09-06 incident, fail-open deadline, and current acceptance steps.

## Defect and automated coverage

The shared scheduler used to require an active session before attempting
recovery. Recovery itself invalidates that session. If the replacement
handshake failed while the network was unavailable, later ticks could keep
retrying the handshake without attempting another UDP flow rebind.

Recovery now uses the retained authenticated `last_seen` timestamp and the
last recovery attempt to retry at the configured interval, even while no
active session exists. Peers that have never authenticated are still handled
by the existing initial-handshake retry logic.

Run the focused regression suite with:

```sh
cargo test --lib scheduler::tests::
```

The suite establishes real Noise sessions between in-memory engines, drops
traffic across multiple recovery intervals, restores delivery after a new
rebind, and verifies fresh session establishment and bidirectional IP packets.
It also covers failed rebind attempts, rate limiting, never-authenticated
peers, and repeated TCP session recovery without UDP rebind requests.

These tests do not emulate iOS radio transitions, Network.framework socket
behavior, or system DNS selection. They reproduce a scheduler defect, not
the exact cause of an earlier field incident.

## First physical iPhone observation (build 2, 2026-09-05)

The user enabled and disabled Airplane Mode without manually restarting the
VPN. The server recorded a fresh authenticated handshake at 18:01:53 +08:00,
subsequent traffic, and a later 3/3 successful tunnel ping. The provider PID
remained 32035. This confirms automatic recovery in this test, but does not
prove the same core runtime survived: iOS may restart a tunnel in the same
provider process. The exact radio-off duration and Wi-Fi state were not
independently captured, so this is not yet the full prolonged-outage test.

The user also observed an incorrect retained Connected label while offline.
Build 3 adds path observations in both the app and extension, a five-second
status freshness limit, and a requirement for new authenticated traffic after
observed path transitions. A satisfied path is not proof of Internet access,
working DNS, or a healthy tunnel. These are presentation/diagnostic changes;
they do not alter DNS, routes, On Demand rules, or restart the VPN on path changes.

Each accepted `startTunnel` receives a new UUID. Provider reports include that
UUID, start time, handshake count/time, UDP rebind attempts/failures, and the
last 30 provider events (including path transitions while the app is suspended).
Rebind acceptance is explicitly not counted as recovery success. Counters and
events cover the current start cycle, not an unlimited persistent history;
OS logs also include the UUID for correlating separate cycles.

Automated Swift tests cover offline priority, expired/missing reports, aging
peer timestamps, new-authentication gating, diagnostics JSON round-trip,
distinct startup IDs, counters, and bounded/deduplicated path events.

Build 3 validation: 23 iOS unit tests and the three-tab UI smoke test passed
on the iPhone 17 Pro Max simulator. Signed iOS and unsigned macOS shared
extension builds passed; the iOS app passed strict code-signature validation.
Build 3 was installed on the physical iPhone at 18:20 +08:00. Replacement
stopped the previous extension; after launching the updated app, no provider
process was running yet. A manual initial Connect is needed before the next
radio-loss test; that initial start is separate from recovery acceptance.

## Physical iPhone acceptance test (build 3 follow-up pending)

1. Install build 3 (or later containing this fix) during an agreed interruption
   window. Keep the existing hostname endpoint, route policy, and tunnel DNS
   for the first test so DNS is not changed at the same time as recovery.
2. Use cellular data, confirm an authenticated connection, and record the
   configured recovery interval, endpoint, upload/download totals, and the
   startup ID / handshake count in Diagnostics.
3. Enable Airplane Mode and ensure Wi-Fi is also off. Keep all radio paths
   unavailable for at least two recovery intervals; use 90 seconds if the
   configured interval is 20 seconds.
   In the foreground the UI should show waiting for network, not Connected.
4. Restore cellular data and leave Wi-Fi off. Do not press Disconnect or
   Connect. Check for a fresh authenticated handshake and increasing traffic
   totals. Record time from restored connectivity to recovery; if the interval
   is 20 seconds, 30 seconds is an initial observation window, not a guaranteed
   network deadline.
   Compare startup IDs: unchanged ID plus new authenticated traffic establishes
   recovery within the same start cycle; a changed ID identifies a tunnel restart.
5. Open an uncached web page to exercise DNS, then repeat with the app in the
   background and the phone locked.
6. If recovery fails, capture diagnostics and provider logs before manually
   disconnecting. Correlate repeated `Rebinding UDP` notices, handshake events,
   endpoint refresh failures, and server-side packet arrival times.

The pass condition is authenticated traffic recovery without a manual VPN
restart. An On Demand restart after pressing Disconnect does not count.

## DNS question remains separate

Endpoint resolution currently runs on a background queue. The scheduler can
retry the already resolved IP without waiting for DNS, which covers a mobile
path interruption when the server's address has not changed. If the server's
public address also changes and the selected DNS is unreachable through the
failed tunnel, that is a separate test requiring resolver-path evidence.
Do not classify it as fixed by this scheduler change.
