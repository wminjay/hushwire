# iOS full-mode IPv6 containment (build 5)

## Decision and scope

Keep `includeAllNetworks = false`, `enforceRoutes = true`, and explicitly set
`excludeLocalNetworks = false`. Add `NEIPv6Settings` with local-only ULA
`fd77:6875:7368::2/128`, the default `::/0` included route, and no excluded
IPv6 routes. The address is a sink, not a server allocation. Packets tagged
`AF_INET6` are dropped before the IPv4-only core and counted on the provider
work queue. Only the first drop is logged; no destinations/payloads are logged.
Full mode rejects MTU below 1280 (the IPv6 minimum in
[RFC 8200 §5](https://www.rfc-editor.org/rfc/rfc8200.html#section-5)); it never
silently drops IPv6 settings or changes the configured IPv4 MTU to compensate.

Apple's [routing guidance](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)
and [enforceRoutes reference](https://developer.apple.com/documentation/networkextension/nevpnprotocol/enforceroutes)
state that enforced included/excluded routes override local routing and app
interface scoping, including IPv6 routes. An ordinary default route alone is
insufficient. `includeAllNetworks` overrides `enforceRoutes`; using both is not
additional protection. Choosing enforced routes preserves IPv4 exclusions and
the existing preflight/failure lifecycle. There is no IPv6 exclusion and no
AAAA filtering, including for destinations with IPv4 `excluded_ips` entries.

The [IPv6 settings](https://developer.apple.com/documentation/networkextension/neipv6settings)
are built by the same tested helper for initial activation, endpoint transition
(old/new IPv4 endpoint exceptions), and endpoint cleanup. Partial route updates
must never omit the IPv6 sink. Existing protocol settings are validated in the
extension, including On Demand starts; incompatible full-mode settings cause a
start failure, not a silent weaker policy. Existing build-4 enforced profiles
remain compatible. A running old extension is not patched by installing files:
upgrade and start a new session to activate the fix.

The preflight remains before network-settings installation. The existing
bounded recovery can genuinely stop the VPN and restore direct networking.
Therefore this is NOT a persistent always-on kill switch before activation or
after disconnect. No general-purpose app IPv6 bypass is permitted while the
full-mode settings are installed. OS-owned control-plane/system exceptions
must not be confused with Safari/ChatGPT traffic. Split/host modes retain their
existing IPv6 bypass semantics; macOS is intentionally unchanged.

## Diagnostics

- `ipv6Policy`: `blocked` for iOS full mode; `bypassed` for split/host modes.
  `tunneled` is reserved, never returned by the current policy.
- `ipv6PolicyActive`: settings installed and provider running (not a probe).
- `ipv6DroppedPackets` / `ipv6DroppedBytes`: current-start totals, reset only
  at a new tunnel start, not at endpoint updates or path changes.
- An older extension lacking these fields displays unknown, never an inferred
  successful block. Policy names alone are not packet-capture evidence.

## Physical-device acceptance — pending, not covered by simulator unit tests

Use a disposable/test session. Do not change the home router or production
server. Record installed build, provider run ID, route policy, timestamps,
network path, and drop-counter deltas. Do not record credentials.

1. With VPN disconnected on IPv6-capable 5G and separately Wi-Fi, establish
   that `https://api6.ipify.org` returns an address. Otherwise a negative VPN
   test is inconclusive. These deliberate baseline requests expose the normal
   network address to the test service.
2. Start full mode; wait for authenticated preflight and `ipv6Policy=blocked`,
   `ipv6PolicyActive=true`. `https://api4.ipify.org` must return the expected
   tunnel exit. `https://api6.ipify.org` must fail, never return the carrier or
   Wi-Fi public IPv6. Use a fresh request to avoid displaying a cached result.
3. Test a numeric public IPv6 HTTPS destination (certificate errors are not
   proof of blocking) and cached/DoH AAAA results; DNS filtering is not relied
   upon. Use scoped packet capture/connection evidence to verify no physical
   IPv6 connection, rather than interpreting a timeout alone.
4. Resume ChatGPT repeatedly and inspect connections to the current AAAA
   addresses of `ios.chat.openai.com`. No app IPv6 connection may establish on
   the physical interface. Geographic errors alone are not proof of a leak or
   of its repair. IPv4 functionality must remain usable.
5. Repeat 2–4 after Wi-Fi -> cellular -> Wi-Fi (use a NON-trusted Wi-Fi for
   continuity), foreground/background and overnight, and after simulated link
   loss/recovery. Record whether the VPN actually stopped: protections do not
   apply after a genuine disconnect under the existing fail-open policy.
6. Verify trusted-Wi-Fi disconnect and departure-triggered On Demand reconnect,
   failed preflight, bounded recovery, manual disconnect and DNS restoration.
   Recheck the IPv6 policy on each new session. Do not mistake the deliberate
   trusted-network disconnect for protection while connected.
7. Repeat with/without IPv4 `excluded_ips`: allowed IPv4 exceptions still go
   direct; IPv6 has no exception. If endpoint rotation can be safely simulated
   on an isolated server, confirm blocking through transition and cleanup.

If enforced `::/0` permits application IPv6 bypass on any supported iOS version,
do not release as leak-fixed. Escalate to a separate `includeAllNetworks`
full-mode policy (reject arbitrary exclusions unless proven compatible), and
revalidate preflight, endpoint DNS and reconnect behavior. Never silently
downgrade full mode to `bypassed`.

## Local verification (2026-09-10)

- iOS simulator unit tests: **36/36 passed**, including 10 new IPv6 policy tests,
  existing Keychain/On Demand tests and bounded-operation/recovery tests.
  Result: `/tmp/HushWireIPv6-build5-mtu-unit-tests.xcresult`.
- Primary-screen navigation UI smoke test: **1/1 passed**, without starting VPN.
  Result: `/tmp/HushWireIPv6-build5-ui-smoke.xcresult`.
- Signed iOS device build: **passed**, build `0.7.0 (5)`; deep/strict code-signature
  verification passed. Build log: `/tmp/HushWireIPv6-build5-device-build.log`.
- Shared macOS app/extension unsigned build: **passed**. No macOS installation
  or network change. Log: `/tmp/HushWireIPv6-build5-macos-build.log`.
- The initial unsigned simulator run passed the new tests but failed existing
  Keychain tests with missing entitlements (`-34018`). A signed retry encountered
  a simulator launch-service failure. Explicit simulator boot and a serial,
  normally signed run passed; the subsequent MTU boundary test run produced
  the 36/36 result above. No tests were skipped
  within the unit-test target.
- Physical iPhone was unavailable. No phone deployment, route change, router
  modification, or production-service restart was performed. All physical-device
  acceptance items above remain pending; this P0 is not yet leak-validated.

### Device deployment follow-up (2026-09-10 21:54, Asia/Taipei)

With the user's approval for a brief phone-VPN interruption, installed
`com.jamie.HushWire.iOS` version `0.7.0 (5)` on the paired iPhone 14 Pro.
CoreDevice confirmed the installed bundle version. The old extension process
was no longer present after installation, and the new app launched successfully.
No new tunnel-extension process was observed in that immediate check; a new
connected session and the physical IPv4/IPv6 acceptance tests are still pending.
The router, servers, and Mac networking were not changed.
