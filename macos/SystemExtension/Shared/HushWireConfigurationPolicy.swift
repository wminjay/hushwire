import Foundation
import Network

enum HushWireRoutePolicy: String, CaseIterable, Identifiable, Sendable {
  case hostRoutesOnly = "host-routes-only"
  case splitRoutes = "split-routes-v1"
  case fullTunnel = "full-tunnel-v1"

  var id: String { rawValue }

  var title: String {
    switch self {
    case .hostRoutesOnly: "主机路由（/32）"
    case .splitRoutes: "自定义分流"
    case .fullTunnel: "默认走隧道"
    }
  }

  var detail: String {
    switch self {
    case .hostRoutesOnly:
      "只把 TOML 中明确列出的 /32 地址交给 HushWire。"
    case .splitRoutes:
      "按 TOML 中的 IPv4 CIDR 精确分流；不接受默认路由，并自动保护 Peer endpoint。"
    case .fullTunnel:
      "IPv4 默认走隧道；IPv6 阻断（尚不支持转发）。IPv4 excluded_ips 与真实 endpoint 保持直连。"
    }
  }

  var allowsDNS: Bool { self != .hostRoutesOnly }

  var requiresAuthenticatedPreflight: Bool { self != .hostRoutesOnly }
}

enum HushWireIPv6Policy: String, Sendable {
  case blocked
  case tunneled
  case bypassed

  static func current(
    for routePolicy: HushWireRoutePolicy,
    hasIPv6Tunnel: Bool = false
  ) -> Self {
    if hasIPv6Tunnel { return .tunneled }
    return routePolicy == .fullTunnel ? .blocked : .bypassed
  }
}

struct HushWireNetworkPolicy: Equatable, Sendable {
  static let routePolicyKey = "routePolicy"
  static let dnsServersKey = "dnsServers"
  static let fullTunnelApprovalOptionKey = "fullTunnelApproved"
  static let hostRoutesOnly = try! HushWireNetworkPolicy(
    routePolicy: .hostRoutesOnly,
    dnsServers: []
  )

  let routePolicy: HushWireRoutePolicy
  let dnsServers: [String]

  init(routePolicy: HushWireRoutePolicy, dnsServers: [String]) throws {
    var normalizedServers: [String] = []
    var seenServers = Set<String>()
    for rawServer in dnsServers {
      let server = rawServer.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !server.isEmpty else { continue }
      guard seenServers.insert(server).inserted else { continue }
      normalizedServers.append(server)
    }

    guard normalizedServers.count <= 4 else {
      throw HushWireCoreError.operation("DNS 服务器最多允许 4 个。")
    }
    if routePolicy == .hostRoutesOnly, !normalizedServers.isEmpty {
      throw HushWireCoreError.operation("/32 主机路由模式不会修改 DNS；请清空 DNS 服务器。")
    }
    for server in normalizedServers {
      if let address = IPv4Address(server) {
        let bytes = Array(address.rawValue)
        guard
          bytes.count == 4,
          bytes[0] != 0,
          bytes[0] < 224,
          bytes != [255, 255, 255, 255]
        else {
          throw HushWireCoreError.operation("DNS 服务器地址不可用：\(server)")
        }
      } else if let address = IPv6Address(server) {
        let bytes = Array(address.rawValue)
        let isUnspecified = bytes.allSatisfy { $0 == 0 }
        let isMulticast = bytes.first == 0xff
        guard bytes.count == 16, !isUnspecified, !isMulticast else {
          throw HushWireCoreError.operation("DNS 服务器地址不可用：\(server)")
        }
      } else {
        throw HushWireCoreError.operation("DNS 服务器必须是有效的 IPv4 或 IPv6 地址：\(server)")
      }
    }

    self.routePolicy = routePolicy
    self.dnsServers = normalizedServers
  }

  init(providerConfiguration: [String: Any]) throws {
    guard
      let rawPolicy = providerConfiguration[Self.routePolicyKey] as? String,
      let routePolicy = HushWireRoutePolicy(rawValue: rawPolicy)
    else {
      throw HushWireCoreError.operation("VPN 配置缺少受支持的路由策略。")
    }
    let dnsServers: [String]
    if let rawDNSServers = providerConfiguration[Self.dnsServersKey] {
      guard let configuredServers = rawDNSServers as? [String] else {
        throw HushWireCoreError.operation("VPN 配置中的 DNS 服务器格式无效。")
      }
      dnsServers = configuredServers
    } else {
      dnsServers = []
    }
    try self.init(routePolicy: routePolicy, dnsServers: dnsServers)
  }

  static func parseDNSServers(_ text: String) -> [String] {
    text.split { character in
      character == "," || character == ";" || character.isWhitespace
    }.map(String.init)
  }

  func addingProviderConfiguration(to configuration: [String: Any]) -> [String: Any] {
    var value = configuration
    value[Self.routePolicyKey] = routePolicy.rawValue
    value[Self.dnsServersKey] = dnsServers
    return value
  }

  var dnsDescription: String {
    dnsServers.isEmpty ? "保持系统 DNS" : dnsServers.joined(separator: ", ")
  }
}

struct HushWireIPv4RouteSpec: Equatable, Hashable, Sendable {
  let network: String
  let prefixLength: UInt8

  var cidr: String { "\(network)/\(prefixLength)" }

  var subnetMask: String {
    switch prefixLength {
    case 0: return "0.0.0.0"
    case 32: return "255.255.255.255"
    default:
      let mask = prefixLength == 0 ? UInt32(0) : UInt32.max << (32 - UInt32(prefixLength))
      return [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }
        .joined(separator: ".")
    }
  }

  func contains(_ address: String) -> Bool {
    guard
      prefixLength <= 32,
      let routeAddress = IPv4Address(network),
      let targetAddress = IPv4Address(address)
    else { return false }
    let routeValue = Self.integerValue(routeAddress)
    let targetValue = Self.integerValue(targetAddress)
    let mask = prefixLength == 0 ? UInt32(0) : UInt32.max << (32 - UInt32(prefixLength))
    return routeValue & mask == targetValue & mask
  }

  func contains(_ route: HushWireIPv4RouteSpec) -> Bool {
    prefixLength <= route.prefixLength && contains(route.network)
  }

  private static func integerValue(_ address: IPv4Address) -> UInt32 {
    address.rawValue.reduce(UInt32(0)) { value, byte in
      (value << 8) | UInt32(byte)
    }
  }
}

struct HushWireIPv6RouteSpec: Equatable, Hashable, Sendable {
  let network: String
  let prefixLength: UInt8

  var cidr: String { "\(network)/\(prefixLength)" }

  func contains(_ address: String) -> Bool {
    guard
      prefixLength <= 128,
      let routeAddress = IPv6Address(network),
      let targetAddress = IPv6Address(address)
    else { return false }
    let routeBytes = Array(routeAddress.rawValue)
    let targetBytes = Array(targetAddress.rawValue)
    guard routeBytes.count == 16, targetBytes.count == 16 else { return false }
    let fullBytes = Int(prefixLength / 8)
    let remainingBits = Int(prefixLength % 8)
    for i in 0..<fullBytes {
      if routeBytes[i] != targetBytes[i] { return false }
    }
    if remainingBits > 0 {
      let mask = UInt8(0xff) << (8 - remainingBits)
      if (routeBytes[fullBytes] & mask) != (targetBytes[fullBytes] & mask) { return false }
    }
    return true
  }

  func contains(_ route: HushWireIPv6RouteSpec) -> Bool {
    prefixLength <= route.prefixLength && contains(route.network)
  }
}

struct HushWireConfigurationSummary: Equatable, Sendable {
  let interface: String
  let transport: String
  let mtu: UInt16
  let peerCount: Int
  let routes: [String]
  let directRoutes: [String]
  let endpoints: [String]
  let resolvedEndpoints: [String]
  let routePolicy: HushWireRoutePolicy
  let dnsServers: [String]
  let ipv6Policy: HushWireIPv6Policy

  init(
    interface: String,
    transport: String,
    mtu: UInt16,
    peerCount: Int,
    routes: [String],
    directRoutes: [String],
    endpoints: [String],
    resolvedEndpoints: [String],
    routePolicy: HushWireRoutePolicy,
    dnsServers: [String],
    ipv6Policy: HushWireIPv6Policy? = nil
  ) {
    self.interface = interface
    self.transport = transport
    self.mtu = mtu
    self.peerCount = peerCount
    self.routes = routes
    self.directRoutes = directRoutes
    self.endpoints = endpoints
    self.resolvedEndpoints = resolvedEndpoints
    self.routePolicy = routePolicy
    self.dnsServers = dnsServers
    self.ipv6Policy = ipv6Policy ?? HushWireIPv6Policy.current(for: routePolicy)
  }

  var routeDescription: String {
    guard routes.count > 6 else { return routes.joined(separator: ", ") }
    return "共 \(routes.count) 条 · "
      + routes.prefix(5).joined(separator: ", ")
      + " …"
  }

  var endpointDescription: String {
    endpoints.joined(separator: ", ")
  }

  var directRouteDescription: String {
    guard !directRoutes.isEmpty else { return "无" }
    guard directRoutes.count > 6 else { return directRoutes.joined(separator: ", ") }
    return "共 \(directRoutes.count) 条 · "
      + directRoutes.prefix(5).joined(separator: ", ")
      + " …"
  }

  var dnsDescription: String {
    dnsServers.isEmpty ? "保持系统 DNS" : dnsServers.joined(separator: ", ")
  }
}

struct HushWireConfigurationPlan: Equatable {
  let summary: HushWireConfigurationSummary
  let includedRoutes: [HushWireIPv4RouteSpec]
  let excludedRoutes: [HushWireIPv4RouteSpec]
  let ipv6Policy: HushWireIPv6Policy
  let ipv6IncludedRoutes: [HushWireIPv6RouteSpec]
  let ipv6ExcludedRoutes: [HushWireIPv6RouteSpec]
  let dnsServers: [String]

  /// Routes rendered into `NEIPv4Settings`.
  ///
  /// Keep `0.0.0.0/0` in the semantic plan and in the HushWire core, but
  /// express it to Apple Packet Tunnel platforms as the equivalent pair of /1
  /// routes. A directly installed default route can appear in the routing table while
  /// sends through a /32-addressed packet tunnel still fail with
  /// `EHOSTUNREACH`. The two /1 routes avoid that special default-route path
  /// without changing configured allowed/excluded-prefix precedence.
  var packetTunnelIncludedRoutes: [HushWireIPv4RouteSpec] {
    includedRoutes.flatMap { route in
      guard route.network == "0.0.0.0", route.prefixLength == 0 else {
        return [route]
      }
      return [
        HushWireIPv4RouteSpec(network: "0.0.0.0", prefixLength: 1),
        HushWireIPv4RouteSpec(network: "128.0.0.0", prefixLength: 1),
      ]
    }
  }

  /// Routes rendered into `NEIPv6Settings` when dual-stack tunneling is active.
  ///
  /// Express `::/0` as the pair of `/1` routes (`::/1` and `8000::/1`), matching
  /// IPv4's `/1` strategy so tunnel default routes strictly win over physical
  /// SLAAC `::/0` routes by longest-prefix match without `enforceRoutes = true`.
  var packetTunnelIPv6IncludedRoutes: [HushWireIPv6RouteSpec] {
    ipv6IncludedRoutes.flatMap { route in
      guard route.prefixLength == 0 else {
        return [route]
      }
      return [
        HushWireIPv6RouteSpec(network: "::", prefixLength: 1),
        HushWireIPv6RouteSpec(network: "8000::", prefixLength: 1),
      ]
    }
  }
}

enum HushWireConfigurationPolicy {
  static let maximumSplitRouteCount = 256
  static let maximumExcludedRouteCount = 256

  static func inspect(
    _ data: Data,
    networkPolicy: HushWireNetworkPolicy = .hostRoutesOnly
  ) throws -> HushWireConfigurationSummary {
    try plan(data, networkPolicy: networkPolicy).summary
  }

  static func plan(
    _ data: Data,
    networkPolicy: HushWireNetworkPolicy = .hostRoutesOnly
  ) throws -> HushWireConfigurationPlan {
    let runtime = try HushWireCoreRuntime(configuration: data)
    return try plan(
      interface: runtime.interfaceMetadata(),
      routes: runtime.routes(),
      networkPolicy: networkPolicy
    )
  }

  static func plan(
    interface: HushWireInterfaceMetadata,
    routes: [HushWireRouteMetadata],
    networkPolicy: HushWireNetworkPolicy
  ) throws -> HushWireConfigurationPlan {
    let tunnelRouteMetadata = routes.filter { $0.routeKind == .included }
    let ipv4TunnelMetadata = tunnelRouteMetadata.filter { $0.family == 4 }
    let ipv6TunnelMetadata = tunnelRouteMetadata.filter { $0.family == 6 }
    let hasIPv6Tunnel = interface.ipv6Address != nil && !ipv6TunnelMetadata.isEmpty
    if !ipv6TunnelMetadata.isEmpty && interface.ipv6Address == nil {
      throw HushWireCoreError.operation("配置包含 IPv6 allowed_ips，请在 [interface] 中设置 address_v6。")
    }
    // IPv6's minimum link MTU applies to both sink and dual-stack interfaces.
    if (networkPolicy.routePolicy == .fullTunnel || hasIPv6Tunnel), interface.mtu < 1280 {
      throw HushWireCoreError.operation("全局模式或 IPv6 双栈隧道要求 MTU 至少为 1280。")
    }
    let configuredExclusionMetadata = routes.filter { $0.routeKind == .excluded }
    let ipv4ExclusionMetadata = configuredExclusionMetadata.filter { $0.family == 4 }
    let ipv6ExclusionMetadata = configuredExclusionMetadata.filter { $0.family == 6 }
    guard !tunnelRouteMetadata.isEmpty else {
      throw HushWireCoreError.operation("配置没有 Peer 路由。")
    }
    guard interface.listen.port == 0 else {
      throw HushWireCoreError.operation("当前 Packet Tunnel 客户端要求 interface.listen 使用端口 0。")
    }
    guard routes.allSatisfy({ $0.endpoint.port != 0 && !$0.endpoint.host.isEmpty }) else {
      throw HushWireCoreError.operation("Peer endpoint 无效。")
    }
    guard configuredExclusionMetadata.count <= maximumExcludedRouteCount else {
      throw HushWireCoreError.operation(
        "直连例外最多接受 \(maximumExcludedRouteCount) 条 excluded_ips。"
      )
    }
    let configuredExclusions = ipv4ExclusionMetadata.map {
      HushWireIPv4RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
    }
    let configuredIPv6Exclusions = ipv6ExclusionMetadata.map {
      HushWireIPv6RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
    }

    let includedRoutes: [HushWireIPv4RouteSpec]
    let excludedRoutes: [HushWireIPv4RouteSpec]
    let ipv6IncludedRoutes: [HushWireIPv6RouteSpec]
    let ipv6ExcludedRoutes: [HushWireIPv6RouteSpec]
    let ipv6Policy = HushWireIPv6Policy.current(
      for: networkPolicy.routePolicy,
      hasIPv6Tunnel: hasIPv6Tunnel
    )
    switch networkPolicy.routePolicy {
    case .hostRoutesOnly:
      guard configuredExclusions.isEmpty && configuredIPv6Exclusions.isEmpty else {
        throw HushWireCoreError.operation("主机路由模式不接受 excluded_ips。")
      }
      guard
        ipv4TunnelMetadata.allSatisfy({ $0.prefixLength == 32 })
          && ipv6TunnelMetadata.allSatisfy({ $0.prefixLength == 128 })
      else {
        throw HushWireCoreError.operation(
          "主机路由模式只接受 /32 或 /128，不接受子网或默认路由。"
        )
      }
      includedRoutes = ipv4TunnelMetadata.map {
        HushWireIPv4RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
      }
      ipv6IncludedRoutes = ipv6TunnelMetadata.map {
        HushWireIPv6RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
      }
      let endpointHosts = Set(
        tunnelRouteMetadata.filter { $0.endpoint.family == 4 }.map { $0.endpoint.host }
      )
      guard !ipv4TunnelMetadata.contains(where: { endpointHosts.contains($0.network) }) else {
        throw HushWireCoreError.operation("主机路由不能与 Peer endpoint 相同，否则会形成路由环路。")
      }
      excludedRoutes = []
      ipv6ExcludedRoutes = []

    case .splitRoutes:
      guard tunnelRouteMetadata.count <= maximumSplitRouteCount else {
        throw HushWireCoreError.operation(
          "自定义分流最多接受 \(maximumSplitRouteCount) 条 allowed_ips。"
        )
      }
      guard tunnelRouteMetadata.allSatisfy({ $0.prefixLength > 0 }) else {
        throw HushWireCoreError.operation(
          "自定义分流不接受 0.0.0.0/0 或 ::/0；如需默认路由请选择默认走隧道。"
        )
      }
      let route = try validateProtectedPolicy(
        interface: interface,
        routes: routes,
        policyName: "自定义分流"
      )
      includedRoutes = ipv4TunnelMetadata.map {
        HushWireIPv4RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
      }
      ipv6IncludedRoutes = ipv6TunnelMetadata.map {
        HushWireIPv6RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
      }
      excludedRoutes = try protectedExclusions(
        configuredExclusions,
        endpoint: route.endpoint.host,
        coveredBy: includedRoutes
      )
      ipv6ExcludedRoutes = try protectedIPv6Exclusions(
        configuredIPv6Exclusions,
        coveredBy: ipv6IncludedRoutes
      )
      try validateDNS(
        networkPolicy.dnsServers,
        endpoint: route.endpoint.host,
        coveredBy: includedRoutes,
        excludedBy: excludedRoutes,
        ipv6CoveredBy: ipv6IncludedRoutes,
        ipv6ExcludedBy: ipv6ExcludedRoutes
      )

    case .fullTunnel:
      guard tunnelRouteMetadata.count <= maximumSplitRouteCount else {
        throw HushWireCoreError.operation(
          "默认隧道最多接受 \(maximumSplitRouteCount) 条 allowed_ips。"
        )
      }
      let defaultRoutes = ipv4TunnelMetadata.filter {
        $0.network == "0.0.0.0" && $0.prefixLength == 0
      }
      guard defaultRoutes.count == 1 else {
        throw HushWireCoreError.operation(
          "默认隧道要求恰好一条 0.0.0.0/0；更具体的 allowed_ips 可覆盖较宽的 excluded_ips。"
        )
      }
      if hasIPv6Tunnel {
        let ipv6Defaults = ipv6TunnelMetadata.filter { $0.prefixLength == 0 }
        guard ipv6Defaults.count == 1 else {
          throw HushWireCoreError.operation(
            "全局模式下开启 IPv6 双栈隧道时，allowed_ips 需包含 ::/0，避免公网 IPv6 泄漏。"
          )
        }
      }
      let route = defaultRoutes[0]
      _ = try validateProtectedPolicy(
        interface: interface,
        routes: routes,
        policyName: "默认隧道"
      )
      includedRoutes = ipv4TunnelMetadata.map {
        HushWireIPv4RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
      }
      ipv6IncludedRoutes = ipv6TunnelMetadata.map {
        HushWireIPv6RouteSpec(network: $0.network, prefixLength: $0.prefixLength)
      }
      excludedRoutes = try protectedExclusions(
        configuredExclusions,
        endpoint: route.endpoint.host,
        coveredBy: includedRoutes
      )
      ipv6ExcludedRoutes = try protectedIPv6Exclusions(
        configuredIPv6Exclusions,
        coveredBy: ipv6IncludedRoutes
      )
      try validateDNS(
        networkPolicy.dnsServers,
        endpoint: route.endpoint.host,
        coveredBy: includedRoutes,
        excludedBy: excludedRoutes,
        ipv6CoveredBy: ipv6IncludedRoutes,
        ipv6ExcludedBy: ipv6ExcludedRoutes
      )
    }

    let peerNames = Set(routes.map(\.peerName))
    let endpoints = Array(Set(routes.map(\.endpointDescription))).sorted()
    let resolvedEndpoints = Array(Set(routes.map { $0.endpoint.displayString })).sorted()
    let summary = HushWireConfigurationSummary(
      interface: interface.displayCIDR,
      transport: interface.transport.title,
      mtu: interface.mtu,
      peerCount: peerNames.count,
      routes: tunnelRouteMetadata.map(\.cidr),
      directRoutes: excludedRoutes.map(\.cidr) + ipv6ExcludedRoutes.map(\.cidr),
      endpoints: endpoints,
      resolvedEndpoints: resolvedEndpoints,
      routePolicy: networkPolicy.routePolicy,
      dnsServers: networkPolicy.dnsServers,
      ipv6Policy: ipv6Policy
    )
    return HushWireConfigurationPlan(
      summary: summary,
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      ipv6Policy: ipv6Policy,
      ipv6IncludedRoutes: ipv6IncludedRoutes,
      ipv6ExcludedRoutes: ipv6ExcludedRoutes,
      dnsServers: networkPolicy.dnsServers
    )
  }

  private static func validateProtectedPolicy(
    interface: HushWireInterfaceMetadata,
    routes: [HushWireRouteMetadata],
    policyName: String
  ) throws -> HushWireRouteMetadata {
    guard Set(routes.map(\.peerName)).count == 1 else {
      throw HushWireCoreError.operation("\(policyName) v1 只接受单 Peer 配置。")
    }
    let route = routes[0]
    guard
      routes.allSatisfy({
        $0.endpoint == route.endpoint
          && $0.configuredEndpoint == route.configuredEndpoint
      }),
      route.endpoint.family == 4,
      route.endpoint.host != "0.0.0.0",
      route.endpoint.port != 0
    else {
      throw HushWireCoreError.operation("\(policyName) v1 要求单个有效的 IPv4 Peer endpoint。")
    }
    guard route.persistentKeepalive > 0 else {
      throw HushWireCoreError.operation("\(policyName)必须启用 persistent_keepalive。")
    }
    switch interface.transport {
    case .udp:
      guard route.udpRebindAfter > route.persistentKeepalive else {
        throw HushWireCoreError.operation(
          "UDP \(policyName)必须设置大于 persistent_keepalive 的 udp_rebind_after。"
        )
      }
    case .tcp:
      guard route.sessionTimeout > UInt64(route.persistentKeepalive) else {
        throw HushWireCoreError.operation(
          "TCP \(policyName)必须启用大于 persistent_keepalive 的 session_timeout。"
        )
      }
    }
    return route
  }

  private static func validateDNS(
    _ dnsServers: [String],
    endpoint: String,
    coveredBy includedRoutes: [HushWireIPv4RouteSpec],
    excludedBy excludedRoutes: [HushWireIPv4RouteSpec],
    ipv6CoveredBy ipv6IncludedRoutes: [HushWireIPv6RouteSpec] = [],
    ipv6ExcludedBy ipv6ExcludedRoutes: [HushWireIPv6RouteSpec] = []
  ) throws {
    guard !dnsServers.contains(endpoint) else {
      throw HushWireCoreError.operation("DNS 服务器不能与被排除的 Peer endpoint 相同。")
    }
    for server in dnsServers {
      if IPv6Address(server) != nil {
        guard ipv6IncludedRoutes.contains(where: { $0.contains(server) }) else {
          throw HushWireCoreError.operation(
            "IPv6 DNS 服务器 \(server) 不在 IPv6 allowed_ips 内；为避免 DNS 中断，已拒绝配置。"
          )
        }
        guard
          isIPv6RoutedToTunnel(
            server,
            includedRoutes: ipv6IncludedRoutes,
            excludedRoutes: ipv6ExcludedRoutes
          )
        else {
          throw HushWireCoreError.operation(
            "IPv6 DNS 服务器 \(server) 位于 excluded_ips 直连例外内；为避免 DNS 走错路径，已拒绝配置。"
          )
        }
      } else {
        guard includedRoutes.contains(where: { $0.contains(server) }) else {
          throw HushWireCoreError.operation(
            "DNS 服务器 \(server) 不在 allowed_ips 内；为避免 DNS 中断，已拒绝配置。"
          )
        }
        guard
          isRoutedToTunnel(
            server,
            includedRoutes: includedRoutes,
            excludedRoutes: excludedRoutes
          )
        else {
          throw HushWireCoreError.operation(
            "DNS 服务器 \(server) 位于 excluded_ips 直连例外内；为避免 DNS 走错路径，已拒绝配置。"
          )
        }
      }
    }
  }

  private static func protectedIPv6Exclusions(
    _ configuredExclusions: [HushWireIPv6RouteSpec],
    coveredBy includedRoutes: [HushWireIPv6RouteSpec]
  ) throws -> [HushWireIPv6RouteSpec] {
    for exclusion in configuredExclusions
    where !includedRoutes.contains(where: { $0.contains(exclusion) }) {
      throw HushWireCoreError.operation(
        "IPv6 直连例外 \(exclusion.cidr) 不在 allowed_ips 内。"
      )
    }
    return configuredExclusions.sorted { left, right in
      if left.prefixLength != right.prefixLength {
        return left.prefixLength > right.prefixLength
      }
      return left.network < right.network
    }
  }

  private static func isIPv6RoutedToTunnel(
    _ address: String,
    includedRoutes: [HushWireIPv6RouteSpec],
    excludedRoutes: [HushWireIPv6RouteSpec]
  ) -> Bool {
    guard
      let includedPrefixLength =
        includedRoutes
        .filter({ $0.contains(address) })
        .map(\.prefixLength)
        .max()
    else { return false }
    let excludedPrefixLength =
      excludedRoutes
      .filter { $0.contains(address) }
      .map(\.prefixLength)
      .max()
    return excludedPrefixLength.map { includedPrefixLength > $0 } ?? true
  }

  private static func protectedExclusions(
    _ configuredExclusions: [HushWireIPv4RouteSpec],
    endpoint: String,
    coveredBy includedRoutes: [HushWireIPv4RouteSpec]
  ) throws -> [HushWireIPv4RouteSpec] {
    for exclusion in configuredExclusions
    where !includedRoutes.contains(where: { $0.contains(exclusion) }) {
      throw HushWireCoreError.operation(
        "直连例外 \(exclusion.cidr) 不在 allowed_ips 内。"
      )
    }

    var exclusions = configuredExclusions
    if isRoutedToTunnel(
      endpoint,
      includedRoutes: includedRoutes,
      excludedRoutes: exclusions
    ) {
      exclusions.append(HushWireIPv4RouteSpec(network: endpoint, prefixLength: 32))
    }
    exclusions.sort { left, right in
      if left.prefixLength != right.prefixLength {
        return left.prefixLength > right.prefixLength
      }
      return left.network < right.network
    }
    return exclusions
  }

  private static func isRoutedToTunnel(
    _ address: String,
    includedRoutes: [HushWireIPv4RouteSpec],
    excludedRoutes: [HushWireIPv4RouteSpec]
  ) -> Bool {
    guard
      let includedPrefixLength =
        includedRoutes
        .filter({ $0.contains(address) })
        .map(\.prefixLength)
        .max()
    else { return false }
    let excludedPrefixLength =
      excludedRoutes
      .filter { $0.contains(address) }
      .map(\.prefixLength)
      .max()
    return
      excludedPrefixLength
      .map { includedPrefixLength > $0 }
      ?? true
  }
}
