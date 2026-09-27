# Client interaction changes — app build 24

- Sidebar labels include their full padded row in the hit region. The offline
  snapshot harness sends actual mouse-down/up events to the empty trailing area
  for all three tabs; the rendered destination page can be inspected.
- Extension properties are compared numerically to the bundled build. A newer
  installed extension is never downgraded. Query and activation callbacks are
  distinguished by request identity. Successful submission is not proof of
  activation: the app re-queries properties before enabling new connections.
- Automatic updates require known, disconnected VPN state and an idle app;
  they never stop a live tunnel. One automatic attempt is allowed per launch,
  with explicit retry after failures. Approval that outlives an app restart is
  checked periodically. Reboot-required results are not mislabeled as installed.
- Full-tunnel approval is bound to a digest of exact TOML bytes, routing policy,
  DNS list, and the IPv4-tunnel/IPv6-block behavior revision. No TOML/private key
  is written to preferences. Confirmation, validation, start submission, and
  configuration delivery recheck the scope; editing it during the prompt cannot
  silently approve another profile. An unchanged profile can reconnect without
  another app confirmation. macOS authorization prompts cannot be suppressed.

Offline checks:

```sh
bash macos/scripts/test-client-policy.sh
bash macos/scripts/test-connection-feedback.sh
bash macos/scripts/test-ipv6-policy.sh
bash macos/scripts/snapshot-client-ui.sh
```

Remaining signed-app acceptance (do not interrupt a primary tunnel for this):
launch with an older extension while disconnected; approve an OS prompt if
required and verify actual build; launch while already connected and verify the
update waits until user disconnects; test rejected approval, retry and reboot
paths; approve a profile once, reconnect/relaunch without another prompt, then
change TOML/DNS and verify it asks again. Cancelling confirmation must not connect.
