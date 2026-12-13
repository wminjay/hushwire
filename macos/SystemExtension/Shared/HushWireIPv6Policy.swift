import Darwin
import Foundation
import NetworkExtension

/// Standard longest-prefix-match routing configuration (`enforceRoutes = false`).
///
/// Both IPv4 (`0.0.0.0/1` + `128.0.0.0/1`) and IPv6 (`::/1` + `8000::/1`) beat
/// physical `/0` default routes via LPM, while `excluded_ips` and `/32` peer
/// endpoints (`>/1`) stay direct and `configd` DHCP / Router Solicitation sockets
/// bound to physical interfaces (`IP_BOUND_IF`) are never overridden by NECP.
enum HushWireRoutingProtection {
  static func apply(to configuration: NETunnelProviderProtocol) {
    configuration.includeAllNetworks = false
    configuration.enforceRoutes = false
    configuration.excludeLocalNetworks = false
  }

  static func validate(
    _ configuration: NETunnelProviderProtocol, routePolicy: HushWireRoutePolicy
  ) throws {
    guard routePolicy == .fullTunnel else { return }
    guard !configuration.includeAllNetworks, !configuration.enforceRoutes,
      !configuration.excludeLocalNetworks
    else {
      throw HushWireCoreError.operation(
        "全局模式路由策略需要更新；请在 HushWire 中重新保存 VPN 配置。")
    }
  }
}

// Preserve existing iOS callers while sharing the same routing configuration.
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
        ipv6.includedRoutes = plan.packetTunnelIPv6IncludedRoutes.map { route in
          NEIPv6Route(
            destinationAddress: route.network,
            networkPrefixLength: NSNumber(value: route.prefixLength)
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
      // Two /1 routes beat any physical SLAAC ::/0 route via longest-prefix match
      // while leaving link-local fe80::/64 and multicast ff00::/8 on the NIC.
      let ipv6 = NEIPv6Settings(addresses: ["fd77:6875:7368::2"], networkPrefixLengths: [128])
      ipv6.includedRoutes = [
        NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1),
        NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1),
      ]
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
