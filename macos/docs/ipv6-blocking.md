# macOS full-tunnel IPv6 blocking (app build 23 / extension build 20)

Full-tunnel mode captures `::/0` using `NEIPv6Settings`, with a local sink address
`fd77:6875:7368::2/128` and no IPv6 excluded routes. This address is not allocated
on the server. `HushWirePacketFamilyFilter` drops/counts every IPv6 packet instead
of submitting it to the IPv4 core. IPv4 forwarding, DNS selection, endpoint
exceptions, and `excluded_ips` retain their previous meanings.

`includeAllNetworks = false`, `enforceRoutes = true`, and
`excludeLocalNetworks = false` prevent implicit local-network route exemptions
without overriding the configured IPv4 direct exceptions. Both the app and the
provider reject unsafe saved full-tunnel protocol flags with a re-save message.
This follows [Apple's route enforcement model](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic).

The same settings builder is used for first activation, endpoint transitions,
route cleanup, and reconnect. MTU < 1280 is rejected before activation. Split and
host-route modes do not install IPv6 settings. Stop/failure use the existing
Network Extension teardown; no network service preference, RouterOS setting, or
server configuration is changed. The OS restores its normal routes on teardown.
IPv6 is not blocked before settings installation or after disconnect/crash; this
is not an always-on system firewall. It targets application IP traffic, not
link-layer/network-maintenance traffic or traffic belonging to other VPNs.

The UI distinguishes intended policy from actual provider state. Old providers
reporting `bypassed`, providers without IPv6 status fields, and inactive providers
must never display “已阻断”. Old extensions require activation/update and reconnect.
Only `running && ipv6PolicyActive && ipv6Policy == blocked` confirms the label;
drop counters are exposed on the diagnostics page and in the copied report.

## Offline checks

```sh
bash macos/scripts/test-ipv6-policy.sh
bash macos/scripts/test-connection-feedback.sh
bash macos/scripts/snapshot-client-ui.sh
```

These validate in-memory Network Extension settings, packet filtering, old/new
provider UI states, and reconnect/endpoint-update builders. They do **not** prove
live macOS routing/teardown or exercise OS approval. The snapshot script never
connects a VPN.

## Live acceptance on a non-critical Mac (pending)

1. Before connecting, verify the physical network actually has working global
   IPv6, for example `curl -6 --max-time 10 https://api64.ipify.org`. Record its
   IPv6 route. A network without working IPv6 cannot validate anti-bypass.
2. Install build 23, approve extension build 20, and select full-tunnel mode with
   MTU >= 1280. Preserve the existing profile; if validation asks for it, save
   the VPN profile again. If physical DNS is IPv6-only, set a reachable IPv4 DNS
   resolver in the profile before connecting.
3. After authenticated connection, confirm the UI reports IPv6 blocked. Test
   `curl -4` to confirm IPv4 egress still works through the intended tunnel.
4. Test forced IPv6 using both a hostname and a pre-resolved IPv6 literal, and
   inspect the IPv6 destination route. IPv6 requests must fail and counters must
   increase. Capture that specific IPv6 destination on physical `en0` (or the
   actual uplink) to check no application payload escapes. A request timeout
   alone, or IPv6 neighbor discovery on the LAN, is not proof of a leak/block.
5. Verify configured IPv4 direct exceptions. Test reconnect and endpoint change;
   IPv6 capture must persist. Test both Wi-Fi and Ethernet when available.
6. Disconnect at an agreed time, verify original IPv6 connectivity and routing
   return, then repeat in split/host mode to confirm IPv6 is untouched.

IPv6-only destinations will not work while blocked. Dual-stack applications may
fall back to IPv4 with a delay. Existing IPv6 connections should also be included
in live testing; OS-specific behavior cannot be established by unit tests alone.
