import Darwin
import NetworkExtension
import XCTest

@testable import HushWireIOS

final class HushWireIPv6PolicyTests: XCTestCase {
  private func makeSettings(
    policy: HushWireRoutePolicy = .fullTunnel,
    mtu: UInt16 = 1280,
    endpoint: String = "192.0.2.10",
    exclusions: [String] = [],
    additionalExclusions: [HushWireIPv4RouteSpec] = []
  ) throws -> NEPacketTunnelNetworkSettings {
    let allowed = policy == .fullTunnel ? "0.0.0.0/0" : "10.77.99.1/32"
    let excluded = exclusions.map { "\"\($0)\"" }.joined(separator: ", ")
    let configuration = """
      [interface]
      name = "ipv6-policy-test"
      address = "10.77.99.2/24"
      listen = "0.0.0.0:0"
      transport = "udp"
      mtu = \(mtu)
      private_key = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="
      [[peer]]
      name = "test-peer"
      endpoint = "\(endpoint):27777"
      allowed_ips = ["\(allowed)"]
      excluded_ips = [\(excluded)]
      psk = "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M="
      public_key = "REREREREREREREREREREREREREREREREREREREREREQ="
      persistent_keepalive = 5
      udp_rebind_after = 15
      """
    let runtime = try HushWireCoreRuntime(configuration: Data(configuration.utf8))
    let interface = try runtime.interfaceMetadata()
    let routes = try runtime.routes()
    let networkPolicy = try HushWireNetworkPolicy(
      routePolicy: policy, dnsServers: policy == .fullTunnel ? ["192.168.100.1"] : [])
    let plan = try HushWireConfigurationPolicy.plan(
      interface: interface, routes: routes, networkPolicy: networkPolicy)
    return HushWirePacketTunnelSettings.make(
      interface: interface, routes: routes, plan: plan,
      additionalExcludedRoutes: additionalExclusions)
  }

  private func assertIPv6Sink(
    _ settings: NEPacketTunnelNetworkSettings, file: StaticString = #filePath, line: UInt = #line
  ) throws {
    let ipv6 = try XCTUnwrap(settings.ipv6Settings, file: file, line: line)
    XCTAssertEqual(ipv6.addresses, ["fd77:6875:7368::2"], file: file, line: line)
    XCTAssertEqual(ipv6.networkPrefixLengths, [128], file: file, line: line)
    XCTAssertEqual(
      ipv6.includedRoutes?.map(\.destinationAddress), ["::", "8000::"],
      file: file, line: line)
    XCTAssertEqual(
      ipv6.includedRoutes?.map(\.destinationNetworkPrefixLength), [1, 1],
      file: file, line: line)
    XCTAssertEqual(ipv6.excludedRoutes?.count, 0, file: file, line: line)
  }

  func testFullTunnelCapturesIPv6DefaultWithoutIPv6Exclusions() throws {
    XCTAssertEqual(HushWireIPv6Policy.current(for: .fullTunnel), .blocked)
    try assertIPv6Sink(makeSettings())
  }

  func testLowMTUIsRejectedWithoutSilentlyDroppingFullModeIPv6Protection() throws {
    for mtu: UInt16 in [576, 1279] {
      XCTAssertThrowsError(try makeSettings(mtu: mtu)) { error in
        XCTAssertTrue(error.localizedDescription.contains("1280"))
      }
      XCTAssertNil(try makeSettings(policy: .hostRoutesOnly, mtu: mtu).ipv6Settings)
    }
    try assertIPv6Sink(makeSettings(mtu: 1280))
  }

  func testIPv4DNSMTUAndEndpointProtectionArePreserved() throws {
    let settings = try makeSettings()
    XCTAssertEqual(settings.tunnelRemoteAddress, "192.0.2.10")
    XCTAssertEqual(settings.ipv4Settings?.addresses, ["10.77.99.2"])
    XCTAssertEqual(settings.ipv4Settings?.subnetMasks, ["255.255.255.255"])
    XCTAssertEqual(
      settings.ipv4Settings?.includedRoutes?.map(\.destinationAddress), ["0.0.0.0", "128.0.0.0"])
    XCTAssertEqual(
      settings.ipv4Settings?.includedRoutes?.map(\.destinationSubnetMask),
      ["128.0.0.0", "128.0.0.0"])
    XCTAssertEqual(settings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), ["192.0.2.10"])
    XCTAssertEqual(settings.dnsSettings?.servers, ["192.168.100.1"])
    XCTAssertEqual(settings.dnsSettings?.matchDomains, [""])
    XCTAssertEqual(settings.dnsSettings?.matchDomainsNoSearch, true)
    XCTAssertEqual(settings.mtu, 1280)
  }

  func testArbitraryIPv4ExclusionsDoNotAllowIPv6Bypass() throws {
    let settings = try makeSettings(exclusions: ["198.51.100.0/24", "203.0.113.7/32"])
    try assertIPv6Sink(settings)
    XCTAssertEqual(
      Set(settings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []),
      Set(["192.0.2.10", "198.51.100.0", "203.0.113.7"]))
  }

  func testEndpointTransitionAndCleanupBothRetainIPv6Sink() throws {
    let transition = try makeSettings(
      endpoint: "192.0.2.11",
      additionalExclusions: [.init(network: "192.0.2.10", prefixLength: 32)])
    let final = try makeSettings(endpoint: "192.0.2.11")
    try assertIPv6Sink(transition)
    try assertIPv6Sink(final)
    XCTAssertEqual(transition.ipv4Settings?.excludedRoutes?.count, 2)
    XCTAssertEqual(final.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), ["192.0.2.11"])
  }

  func testRecreatedSettingsRetainIPv6Protection() throws {
    // Every activation (including On Demand/reconnect) uses the same stateless builder.
    for _ in 0..<3 { try assertIPv6Sink(makeSettings()) }
  }

  func testSplitAndHostRoutesDoNotCaptureUnrequestedIPv6Traffic() throws {
    for policy in [HushWireRoutePolicy.hostRoutesOnly, .splitRoutes] {
      XCTAssertEqual(HushWireIPv6Policy.current(for: policy), .bypassed)
      XCTAssertNil(try makeSettings(policy: policy).ipv6Settings)
    }
  }

  func testEnforcementDoesNotEnableMutuallyExclusiveIncludeAllNetworks() throws {
    let configuration = NETunnelProviderProtocol()
    configuration.includeAllNetworks = true
    configuration.enforceRoutes = true
    configuration.excludeLocalNetworks = true
    HushWireIOSRoutingProtection.apply(to: configuration)
    XCTAssertFalse(configuration.includeAllNetworks)
    XCTAssertFalse(configuration.enforceRoutes)
    XCTAssertFalse(configuration.excludeLocalNetworks)
    XCTAssertNoThrow(
      try HushWireIOSRoutingProtection.validate(configuration, routePolicy: .fullTunnel))
  }

  func testUnsafeSavedFullTunnelProtocolsAreRejected() {
    for variant in 0..<3 {
      let configuration = NETunnelProviderProtocol()
      HushWireIOSRoutingProtection.apply(to: configuration)
      if variant == 0 { configuration.includeAllNetworks = true }
      if variant == 1 { configuration.enforceRoutes = true }
      if variant == 2 { configuration.excludeLocalNetworks = true }
      XCTAssertThrowsError(
        try HushWireIOSRoutingProtection.validate(configuration, routePolicy: .fullTunnel))
    }
  }

  func testIPv6IsDroppedAndCountedInsteadOfSubmittedToCore() {
    var filter = HushWirePacketFamilyFilter()
    XCTAssertFalse(filter.shouldSubmitToIPv4Core(family: AF_INET6, byteCount: 1280))
    XCTAssertFalse(filter.shouldSubmitToIPv4Core(family: AF_INET6, byteCount: 40))
    XCTAssertTrue(filter.shouldSubmitToIPv4Core(family: AF_INET, byteCount: 100))
    XCTAssertFalse(filter.shouldSubmitToIPv4Core(family: AF_UNSPEC, byteCount: 100))
    XCTAssertEqual(filter.ipv6DroppedPackets, 2)
    XCTAssertEqual(filter.ipv6DroppedBytes, 1320)
    filter = HushWirePacketFamilyFilter()
    XCTAssertEqual(filter.ipv6DroppedPackets, 0)
    XCTAssertEqual(filter.ipv6DroppedBytes, 0)
  }
}
