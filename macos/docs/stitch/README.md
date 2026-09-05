# macOS client — Stitch design implementation

Design project: https://stitch.withgoogle.com/projects/14607475337245200829

## Reference screens

| Page | Stitch screen | Local reference |
| --- | --- | --- |
| Connection | `2f521bbb4f474bb89dc0b0ac5b4f1dcb` | [PNG](connection.png), [HTML](connection.html) |
| Configuration — user-selected baseline | `7dc215721dc84ca4877614831a51cd70` | [PNG](configuration-original.png), [HTML](configuration-original.html) |
| Diagnostics | `2b17fec96eee4039bc7f5987c67d8652` | [PNG](diagnostics.png), [HTML](diagnostics.html) |

The earlier implementation mistakenly used a subsequently generated configuration
variant `e90986b911eb40a89153c337ae4835c7`. Its `configuration.png` / `.html` exports
are retained only as history; they are NOT the current design baseline.
The user explicitly selected `7dc215721dc84ca4877614831a51cd70`. Do not regenerate
or substitute another configuration design without user agreement.
These files are generated design references, not executable application UI.
Their example addresses, logs, versions and traffic are illustrative only.
The HTML references use external font/Tailwind resources; they are not shipped in the app.

## Native implementation

- `SystemExtensionContentView.swift`: persistent three-page sidebar, compact inline
  connection action, cumulative traffic cards, two-column metadata, separate routing
  and DNS cards, a unified connection-details card with collapsible routes,
  diagnostics status banner/maintenance/activity.
- `MacClientStyle.swift`: reference text blue `#0056C6`, action blue `#2878FF`,
  teal `#006B5F`, light canvas `#F8F9FA`, 8-point connection cards / 12-point
  configuration and diagnostics cards, 32-point content margins.
- Inter and JetBrains Mono match the reference typography, with native CJK fallback.
  Fonts are bundled offline with their SIL Open Font Licenses (from
  [Google Fonts Inter](https://github.com/google/fonts/tree/main/ofl/inter) and
  [JetBrains Mono](https://github.com/google/fonts/tree/main/ofl/jetbrainsmono)).
- Fixed 195-point sidebar instead of NavigationSplitView; hidden title-bar style
  retains system window controls but removes the large toolbar and floating sidebar.
  Native focus/keyboard behavior, dark appearance and scrolling remain available.
  Default window is 1020 × 780 points; minimum is 800 × 600. Small windows scroll
  vertically; long endpoint/handshake values wrap rather than widening the window.

## High-fidelity pass

The first implementation was structural rather than a faithful reproduction.
The second pass uses the exported HTML measurements and full-resolution PNGs:

| Connection page element | Reference | Native implementation |
| --- | --- | --- |
| Sidebar width | 195 px | 195 pt |
| Main inset / stack gap | 32 / 16 px | 32 / 16 pt |
| Heading | 26 px Inter | 26 pt Inter |
| Status symbol / card padding | 40 / 20 px | 40 / 20 pt |
| Traffic stack | session, label, blue mono bytes | same order and typography |
| Metadata | server/interface, protocol/policy, MTU/DNS | same 2-column mapping |
| Peer summary | compact inline labeled fields | same, wraps in smaller windows |

Configuration follows the user-selected original: 64-point fixed header, a centered
600-point column, 20-point card padding, full-width segmented control with an
editable/read-only badge, DNS explanation above its full-width input, and server /
tunnel address fields above collapsible included/direct route regions in one card.
The save action is centered below the cards, with a 384-point maximum width.
Diagnostics restores the yellow recovery banner and restrained maintenance controls.
Unrequested section icons, page subtitles, oversized pills and redundant traffic
rows from the first implementation were removed.

Intentional remaining differences: the user-requested iOS brand icon is retained;
one compact sidebar is used consistently instead of three slightly different ones
in the generated references; macOS window buttons and SF Symbols remain native.
Real state text is never replaced by fictitious generated status/logs. Configuration
scrolls at 1020 × 780, as the original reference does. Server, tunnel address and
route fields remain read-only TOML data, not fake editable controls. The actual
tunnel address is labeled accurately instead of inventing a `HushWire0` device name.

[Same-size connection comparison](validation/connection-comparison.png): left is
the Stitch window cropped from its scene, right is the actual native window using
offline fixture data matching the reference (not a real VPN connection).

[Original configuration comparison](validation/configuration-comparison.png) uses
the explicitly selected `7dc215…` reference and a split-routing offline fixture.

## Deliberate corrections to generated content

- App version, extension state, endpoints, handshake and traffic come from the
  existing controller; no hard-coded sample state is used in the shipped view.
- Upload/download are cumulative session bytes, not throughput. Unavailable data
  shows an em dash. No invented rates, latency, uptime or timestamped log history.
- Latest activity is the existing redacted controller message, not fabricated logs.
- Connection state, authentication readiness and recovery remain distinct.
- The configuration page preserves existing policy validation, active-session
  editing restrictions and the explicit full-tunnel confirmation.
- Extension activation remains disabled while connected. Diagnostic copy excludes
  configuration secrets. No new cipher selector, multi-profile or Wi-Fi automation.

## Validation scope

Unsigned macOS development build; native window screenshots with an offline stub
controller for connected, disconnected/configuration and recovery states, including
800 × 600 and dark appearance. Offline screenshots do not start a VPN or inspect
production credentials. This is UI validation, not a new network/extension release test.

No tunnel controller, provider, server configuration, routing or DNS implementation
was changed for this redesign. Installing/signing a release remains a separate step.

Reproduce after building the core (requires macOS screen recording permission):

```sh
bash macos/scripts/snapshot-client-ui.sh
xcrun swift macos/Tests/Visual/CompareConnection.swift
xcrun swift macos/Tests/Visual/CompareConfiguration.swift
```

The fixture controller is compiled only by that script, never by an application
target. Output includes connected, configured/disconnected, recovery, empty state,
small-window and dark-mode snapshots in `dist/ui-snapshots`.
