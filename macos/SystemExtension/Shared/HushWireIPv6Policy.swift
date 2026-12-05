import Darwin
import Foundation
import NetworkExtension

/// Enforce both address families without changing IPv4 excluded_ips semantics.
/// includeAllNetworks would override enforceRoutes and change reconnection behavior.
enum HushWireRoutingProtection {
  static func apply(to configuration: NETunnelProviderProtocol) {
    configuration.includeAllNetworks = false
    configuration.enforceRoutes = true
    configuration.excludeLocalNetworks = false
  }

  static func validate(
    _ configuration: NETunnelProviderProtocol, routePolicy: HushWireRoutePolicy
  ) throws {
    guard routePolicy == .fullTunnel else { return }
    guard !configuration.includeAllNetworks, configuration.enforceRoutes,
      !configuration.excludeLocalNetworks
    else {
      throw HushWireCoreError.operation(
        "全局模式需要强制 IPv4/IPv6 路由保护；请在 HushWire 中重新保存 VPN 配置。")
    }
  }
}

// Preserve existing iOS callers while sharing the same enforcement on macOS.
typealias HushWireIOSRoutingProtection = HushWireRoutingProtection

/// Used by the provider for initial activation AND every endpoint route update.
enum HushWirePacketTunnelSettings {
  static func make(
    interface: HushWireInterfaceMetadata,
    routes: [HushWireRouteMetadata],
    plan: HushWireConfigurationPlan,
    additionalExcludedRoutes: [HushWireIPv4RouteSpec] = []
  ) -> NEPacketTunnelNetworkSettings {
    let tunnelEndpoint =
      routes.first { $0.routeKind == .included }?.endpoint.host
      ?? routes[0].endpoint.host
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelEndpoint)
    // A /32 avoids implicitly adding the entire IPv4 interface subnet.
    let ipv4 = NEIPv4Settings(addresses: [interface.address], subnetMasks: ["255.255.255.255"])
    ipv4.includedRoutes = plan.packetTunnelIncludedRoutes.map {
      NEIPv4Route(destinationAddress: $0.network, subnetMask: $0.subnetMask)
    }
    let exclusions = Array(Set(plan.excludedRoutes + additionalExcludedRoutes)).sorted {
      if $0.prefixLength != $1.prefixLength { return $0.prefixLength > $1.prefixLength }
      return $0.network < $1.network
    }
    ipv4.excludedRoutes = exclusions.map {
      NEIPv4Route(destinationAddress: $0.network, subnetMask: $0.subnetMask)
    }
    settings.ipv4Settings = ipv4

    switch plan.ipv6Policy {
    case .tunneled:
      if let ipv6Address = interface.ipv6Address {
        let ipv6 = NEIPv6Settings(addresses: [ipv6Address], networkPrefixLengths: [128])
        ipv6.includedRoutes = plan.packetTunnelIPv6IncludedRoutes.map {
          NEIPv6Route(
            destinationAddress: $0.network,
            networkPrefixLength: NSNumber(value: $0.prefixLength)
          )
        }
        ipv6.excludedRoutes = plan.ipv6ExcludedRoutes.map {
          NEIPv6Route(
            destinationAddress: $0.network,
            networkPrefixLength: NSNumber(value: $0.prefixLength)
          )
        }
        settings.ipv6Settings = ipv6
      }
    case .blocked:
      // Local sink address only, NOT an allocated server-side IPv6 tunnel address.
      let ipv6 = NEIPv6Settings(addresses: ["fd77:6875:7368::2"], networkPrefixLengths: [128])
      ipv6.includedRoutes = [NEIPv6Route.default()]
      ipv6.excludedRoutes = []
      settings.ipv6Settings = ipv6
    case .bypassed:
      break
    }

    if !plan.dnsServers.isEmpty {
      let dns = NEDNSSettings(servers: plan.dnsServers)
      dns.matchDomains = [""]
      dns.matchDomainsNoSearch = true
      settings.dnsSettings = dns
    }
    settings.mtu = NSNumber(value: interface.mtu)
    return settings
  }
}

/// Provider-work-queue confined. Enforces IPv6 blocking when not in dual-stack mode.
struct HushWirePacketFamilyFilter {
  var allowIPv6 = false
  private(set) var ipv6DroppedPackets: UInt64 = 0
  private(set) var ipv6DroppedBytes: UInt64 = 0

  mutating func shouldSubmitToCore(family: Int32, byteCount: Int) -> Bool {
    switch family {
    case AF_INET:
      return true
    case AF_INET6:
      if allowIPv6 { return true }
      ipv6DroppedPackets &+= 1
      ipv6DroppedBytes &+= UInt64(max(0, byteCount))
      return false
    default:
      return false
    }
  }

  mutating func shouldSubmitToIPv4Core(family: Int32, byteCount: Int) -> Bool {
    shouldSubmitToCore(family: family, byteCount: byteCount)
  }
}
