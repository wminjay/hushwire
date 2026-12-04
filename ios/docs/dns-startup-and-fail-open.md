# DNS startup hang and bounded recovery (build 4)

## Evidence, 2026-09-06

The physical iPhone had eight HushWireIOS crash reports between 07:05 and
07:10 +08:00. Two retrieved reports have the same main-thread stack:
controller initialization → load/inspect saved profile → hw_runtime_create →
Router::new → PeerEndpoint::resolve → getaddrinfo. Both were scene-creation
watchdog terminations (0x8BADF00D) after approximately 20 seconds.

The server last authenticated the phone at approximately 00:50:38 +08:00.
Another peer on that server continued exchanging traffic. These observations
establish an app DNS hang and an unhealthy tunnel, not the original cause of
the nighttime outage. No server restart or configuration change was used.

## Implementation

- iOS profile inspection awaits a background worker; UI rendering, VPN manager
  loading, and Disconnect do not wait synchronously for DNS. Caller deadline:
  8 seconds. Detailed profile inspection can still fail offline; cached peer
  IPs are not substituted for actual validation.
- Startup runtime preparation is off the provider work queue with a 10-second
  deadline. Full/split tunnel routes and DNS remain unapplied until the
  authenticated preflight succeeds (existing 15-second handshake deadline).
- DNS refresh has an 8-second caller deadline. Blocking OS resolver calls
  cannot be cancelled, so workers are single-flight and process-shared, with
  separate preparation/refresh slots. A timeout does not enqueue more blocked
  workers. Late results cannot apply to a different runtime generation.
- Core endpoint resolution clones immutable configuration and releases the
  in-flight engine-call guard before DNS. Core stop no longer waits for that
  resolver. The FFI caller still retains the runtime for the call's lifetime.
- On iOS, peers with configured liveness detection enter system reasserting
  at the configured timeout. After a further 30 seconds of authenticated
  silence the extension stops and calls cancelTunnelWithError, allowing iOS
  to remove the tunnel and its DNS/routes. Merely changing a UI label is not
  cleanup. New authenticated traffic resets this decision.
- A 30-second retry cooldown is retained in extension preferences across
  starts. On Demand rules remain enabled and iOS schedules retries; there is
  no promise of an exact reconnection time. Explicitly confirmed full-tunnel
  starts can bypass cooldown. No network settings are installed during it.
- Peers that explicitly disable liveness detection retain that setting; an
  idle peer without probes cannot be classified as failed by silence alone.
- The fail-open deadline is iOS-only; macOS/server recovery policy is not
  changed. Shared nonblocking preparation and Core stop improvements also
  compile for macOS.

Fail-open intentionally permits ordinary direct traffic and normal system
DNS when the VPN is unavailable. It is not a kill switch. No physical network
means no Internet even after the VPN has released its settings.

## Validation and remaining acceptance

Local checks: 117 Rust tests and clippy with warnings denied; 26 iOS unit
tests including a deliberately blocked worker, UI executor responsiveness,
bounded timeout/admission, and recovery deadline boundary cases. The Core test
verifies an owned resolution request no longer pins stop or runtime lifetime.
These do not substitute for iOS routing/DNS cleanup acceptance.

An unfiltered simulator run also attempted three provisioned-device lifecycle
tests. They failed because the simulator had no imported profile/connect
control; the 26 unit tests and the visual smoke test passed. Do not report
the unfiltered run as green. Scope simulator runs to HushWireIOSTests and
HushWireIOSVisualUITests; the lifecycle suite needs a separately provisioned
physical device and, for the traffic test, an external packet sender.

Physical checks still required:

Build 4 was installed on the physical iPhone at approximately 07:41 +08:00.
The server recorded a new authenticated confirmation at 07:41:39 without a
manual Connect after replacement. The app was launched at 07:41:50. This
successful fresh start does not establish that the overnight fault or the
new fail-open/automatic retry path has passed prolonged-outage testing.

1. Cold-launch with the saved hostname profile while connectivity is broken.
   Tabs and Disconnect must remain responsive even if inspection times out.
2. Start normally on cellular data. Record startup ID and liveness timeout.
3. Lose connectivity beyond timeout + 30 seconds. Verify the extension actually
   ends the tunnel, not just its UI label; confirm VPN DNS/routes are removed.
4. Restore the physical network without pressing Connect. Observe On Demand
   retry and authenticated traffic; allow for cooldown and iOS scheduling.
5. Repeat while backgrounded/locked and with an unreachable DNS server in an
   isolated test configuration. Verify uncached DNS and web requests after
   fallback. Do not disrupt the shared production server to simulate failure.
