import CryptoKit
import Foundation

struct HushWireMacProfile: Codable, Identifiable, Equatable, Sendable {
  let id: UUID
  var name: String
  var routePolicyRawValue: String
  var dnsServers: [String]
  var endpointSummary: String
  var interfaceSummary: String
  var transport: String
  let createdAt: Date
  var updatedAt: Date

  var routePolicy: HushWireRoutePolicy {
    get { HushWireRoutePolicy(rawValue: routePolicyRawValue) ?? .hostRoutesOnly }
    set { routePolicyRawValue = newValue.rawValue }
  }

  init(
    id: UUID = UUID(),
    name: String,
    routePolicy: HushWireRoutePolicy,
    dnsServers: [String] = [],
    endpointSummary: String = "",
    interfaceSummary: String = "",
    transport: String = "",
    createdAt: Date = Date(),
    updatedAt: Date = Date()
  ) {
    self.id = id
    self.name = name
    self.routePolicyRawValue = routePolicy.rawValue
    self.dnsServers = dnsServers
    self.endpointSummary = endpointSummary
    self.interfaceSummary = interfaceSummary
    self.transport = transport
    self.createdAt = createdAt
    self.updatedAt = updatedAt
  }
}

struct HushWireMacProfileInspection: Equatable, Sendable {
  let summary: HushWireConfigurationSummary
  let inferredPolicy: HushWireRoutePolicy
}

enum HushWireTOMLDNS {
  /// Extract DNS servers from `[interface]` (`dns = ["1.1.1.1", "8.8.8.8"]` or
  /// WireGuard-style `dns = "1.1.1.1, 8.8.8.8"`). Returns `nil` when no `dns`
  /// key is present in `[interface]`.
  static func parse(from toml: String) -> [String]? {
    let lines = toml.components(separatedBy: .newlines)
    var inInterface = false
    for line in lines {
      let stripped = stripComment(line).trimmingCharacters(in: .whitespaces)
      if stripped.isEmpty { continue }
      if stripped.hasPrefix("[") {
        inInterface = stripped == "[interface]"
        continue
      }
      guard inInterface else { continue }
      guard let eq = stripped.firstIndex(of: "=") else { continue }
      let key = stripped[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
      guard key == "dns" else { continue }
      let rawValue = stripped[stripped.index(after: eq)...].trimmingCharacters(in: .whitespaces)
      return parseValue(rawValue)
    }
    return nil
  }

  /// Update or insert `dns = [...]` inside `[interface]` without disturbing
  /// other fields or comments. Removes the `dns` line when `servers` is empty.
  static func updating(_ toml: String, dnsServers: [String]) -> String {
    let normalized = dnsServers
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }
    let formattedLine: String? =
      normalized.isEmpty
      ? nil
      : "dns = [\(normalized.map { "\"\($0)\"" }.joined(separator: ", "))]"

    var lines = toml.components(separatedBy: .newlines)
    var inInterface = false
    var interfaceHeaderIndex: Int?
    var lastInterfaceContentIndex: Int?
    var existingDNSLineIndex: Int?

    for index in lines.indices {
      let stripped = stripComment(lines[index]).trimmingCharacters(in: .whitespaces)
      if stripped.hasPrefix("[") {
        if stripped == "[interface]" {
          inInterface = true
          interfaceHeaderIndex = index
          lastInterfaceContentIndex = index
        } else {
          inInterface = false
        }
        continue
      }
      guard inInterface else { continue }
      if !stripped.isEmpty {
        lastInterfaceContentIndex = index
      }
      if let eq = stripped.firstIndex(of: "=") {
        let key = stripped[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
        if key == "dns" {
          existingDNSLineIndex = index
          break
        }
      }
    }

    if let existingDNSLineIndex {
      if let formattedLine {
        lines[existingDNSLineIndex] = formattedLine
      } else {
        lines.remove(at: existingDNSLineIndex)
      }
      return lines.joined(separator: "\n")
    }

    guard let formattedLine else { return toml }
    if let insertAfter = lastInterfaceContentIndex ?? interfaceHeaderIndex {
      lines.insert(formattedLine, at: insertAfter + 1)
      return lines.joined(separator: "\n")
    }
    return toml
  }

  private static func stripComment(_ line: String) -> String {
    var inQuotes = false
    var escaped = false
    for index in line.indices {
      let ch = line[index]
      if escaped {
        escaped = false
        continue
      }
      if ch == "\\" && inQuotes {
        escaped = true
      } else if ch == "\"" {
        inQuotes.toggle()
      } else if ch == "#" && !inQuotes {
        return String(line[..<index])
      }
    }
    return line
  }

  private static func parseValue(_ rawValue: String) -> [String] {
    var cleaned = rawValue
    if cleaned.hasPrefix("[") && cleaned.hasSuffix("]") {
      cleaned = String(cleaned.dropFirst().dropLast())
    }
    let items = cleaned.split { $0 == "," || $0 == ";" || $0.isWhitespace }
    return items.compactMap { part in
      let trimmed = part.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
      return trimmed.isEmpty ? nil : trimmed
    }
  }
}

enum HushWireMacProfileInspector {
  static let maximumConfigurationSize = 1_048_576

  static func inferRoutePolicy(from routes: [HushWireRouteMetadata]) -> HushWireRoutePolicy {
    let included = routes.filter { $0.routeKind == .included }
    let hasDefaultRoute = included.contains {
      ($0.family == 4 && $0.network == "0.0.0.0" && $0.prefixLength == 0)
        || ($0.family == 6 && $0.prefixLength == 0)
    }
    if hasDefaultRoute { return .fullTunnel }
    let hasExcludedRoutes = routes.contains { $0.routeKind == .excluded }
    let allHostRoutes = included.allSatisfy {
      ($0.family == 4 && $0.prefixLength == 32) || ($0.family == 6 && $0.prefixLength == 128)
    }
    if !hasExcludedRoutes && !included.isEmpty && allHostRoutes {
      return .hostRoutesOnly
    }
    return .splitRoutes
  }

  static func inspectWithInferredPolicy(_ data: Data) throws -> HushWireMacProfileInspection {
    try validateSize(data)
    let runtime = try HushWireCoreRuntime(configuration: data)
    let interface = try runtime.interfaceMetadata()
    let routes = try runtime.routes()
    let inferred = inferRoutePolicy(from: routes)
    let parsedDNS =
      String(data: data, encoding: .utf8).flatMap { HushWireTOMLDNS.parse(from: $0) } ?? []
    let effectiveDNS = inferred.allowsDNS ? parsedDNS : []
    let networkPolicy = try HushWireNetworkPolicy(
      routePolicy: inferred,
      dnsServers: effectiveDNS
    )
    let plan = try HushWireConfigurationPolicy.plan(
      interface: interface,
      routes: routes,
      networkPolicy: networkPolicy
    )
    return HushWireMacProfileInspection(summary: plan.summary, inferredPolicy: inferred)
  }

  static func inspect(
    _ data: Data,
    networkPolicy: HushWireNetworkPolicy
  ) throws -> HushWireConfigurationSummary {
    try validateSize(data)
    return try HushWireConfigurationPolicy.inspect(data, networkPolicy: networkPolicy)
  }

  static func validateSize(_ data: Data) throws {
    guard !data.isEmpty else {
      throw HushWireCoreError.operation("配置内容为空。")
    }
    guard data.count <= maximumConfigurationSize else {
      throw HushWireCoreError.operation("配置文件超过 1 MiB，已拒绝。")
    }
  }

  static func normalizedName(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? "未命名配置" : String(trimmed.prefix(80))
  }
}

enum HushWireMacProfileStore {
  private struct MetadataEnvelope: Codable {
    let schemaVersion: Int
    var profiles: [HushWireMacProfile]
  }

  private static let metadataKey = "hushwire.macos.profiles.metadata.v1"
  private static let selectedProfileKey = "hushwire.macos.profiles.selected.v1"
  private static let profilesDirectoryComponents = [
    "Library", "Application Support", "HushWire", "profiles",
  ]

  static var selectedProfileID: UUID? {
    get {
      UserDefaults.standard.string(forKey: selectedProfileKey).flatMap(UUID.init(uuidString:))
    }
    set {
      if let newValue {
        UserDefaults.standard.set(newValue.uuidString, forKey: selectedProfileKey)
      } else {
        UserDefaults.standard.removeObject(forKey: selectedProfileKey)
      }
    }
  }

  static func loadProfiles() -> [HushWireMacProfile] {
    guard
      let data = UserDefaults.standard.data(forKey: metadataKey),
      let envelope = try? JSONDecoder().decode(MetadataEnvelope.self, from: data),
      envelope.schemaVersion == 1
    else { return [] }
    return envelope.profiles.sorted {
      if $0.updatedAt != $1.updatedAt { return $0.updatedAt > $1.updatedAt }
      return $0.name.localizedStandardCompare($1.name) == .orderedAscending
    }
  }

  static func saveProfiles(_ profiles: [HushWireMacProfile]) {
    let envelope = MetadataEnvelope(schemaVersion: 1, profiles: profiles)
    if let data = try? JSONEncoder().encode(envelope) {
      UserDefaults.standard.set(data, forKey: metadataKey)
    }
  }

  static func loadConfiguration(for profileID: UUID) throws -> Data {
    try Data(contentsOf: try profileFileURL(for: profileID))
  }

  static func storeConfiguration(_ data: Data, for profileID: UUID) throws {
    let fileManager = FileManager.default
    let directory = try profilesDirectoryURL()
    try fileManager.createDirectory(
      at: directory,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    try fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
    let fileURL = directory.appendingPathComponent("\(profileID.uuidString).toml", isDirectory: false)
    try data.write(to: fileURL, options: [.atomic])
    try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
  }

  static func addProfile(
    name: String,
    configuration: Data,
    summary: HushWireConfigurationSummary
  ) throws -> HushWireMacProfile {
    var profiles = loadProfiles()
    let unique = uniqueName(HushWireMacProfileInspector.normalizedName(name), existing: profiles)
    let now = Date()
    let profile = HushWireMacProfile(
      name: unique,
      routePolicy: summary.routePolicy,
      dnsServers: summary.dnsServers,
      endpointSummary: summary.endpoints.first ?? "",
      interfaceSummary: summary.interface,
      transport: summary.transport,
      createdAt: now,
      updatedAt: now
    )
    try storeConfiguration(configuration, for: profile.id)
    profiles.append(profile)
    saveProfiles(profiles)
    selectedProfileID = profile.id
    return profile
  }

  static func updateProfile(_ profile: HushWireMacProfile, configuration: Data? = nil) throws {
    if let configuration {
      try storeConfiguration(configuration, for: profile.id)
    }
    var profiles = loadProfiles()
    if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
      profiles[index] = profile
    } else {
      profiles.append(profile)
    }
    saveProfiles(profiles)
  }

  static func deleteProfile(_ profileID: UUID) throws -> [HushWireMacProfile] {
    if let url = try? profileFileURL(for: profileID),
      FileManager.default.fileExists(atPath: url.path)
    {
      try FileManager.default.removeItem(at: url)
    }
    var profiles = loadProfiles()
    profiles.removeAll { $0.id == profileID }
    saveProfiles(profiles)
    if selectedProfileID == profileID {
      selectedProfileID = profiles.first?.id
    }
    return profiles
  }

  static func syncActiveConfiguration(from profileID: UUID) throws {
    let data = try loadConfiguration(for: profileID)
    try HushWireConfigurationStore.install(data)
  }

  static func migrateLegacyActiveConfigurationIfNeeded(
    routePolicy: HushWireRoutePolicy,
    dnsServers: [String]
  ) -> HushWireMacProfile? {
    guard loadProfiles().isEmpty, HushWireConfigurationStore.exists(),
      let legacyData = try? HushWireConfigurationStore.load()
    else { return nil }
    let now = Date()
    let profile = HushWireMacProfile(
      name: "默认配置",
      routePolicy: routePolicy,
      dnsServers: dnsServers,
      endpointSummary: "",
      interfaceSummary: "",
      transport: "",
      createdAt: now,
      updatedAt: now
    )
    do {
      try storeConfiguration(legacyData, for: profile.id)
      saveProfiles([profile])
      selectedProfileID = profile.id
      return profile
    } catch {
      return nil
    }
  }

  static func templateTOML(
    privateKey: String = "<填写本机 PrivateKey>",
    psk: String = "<填写双方共享 PSK>"
  ) -> String {
    """
    [interface]
    name = "utun10"
    address = "10.77.0.2/24"
    listen = "0.0.0.0:0"
    transport = "udp"
    mtu = 1280
    # dns = ["1.1.1.1", "8.8.8.8"]
    private_key = "\(privateKey)"

    [[peer]]
    name = "server"
    endpoint = "203.0.113.20:27777"
    allowed_ips = ["0.0.0.0/0"]
    excluded_ips = ["192.168.0.0/16", "10.0.0.0/8"]
    psk = "\(psk)"
    public_key = "<填写服务端 PublicKey>"
    persistent_keepalive = 25
    udp_rebind_after = 90
    """
  }

  private static func uniqueName(_ base: String, existing: [HushWireMacProfile]) -> String {
    let names = Set(existing.map(\.name))
    guard names.contains(base) else { return base }
    for suffix in 2...9_999 {
      let candidate = "\(base) \(suffix)"
      if !names.contains(candidate) { return candidate }
    }
    return "\(base) \(UUID().uuidString.prefix(4))"
  }

  private static func profileFileURL(for profileID: UUID) throws -> URL {
    try profilesDirectoryURL().appendingPathComponent(
      "\(profileID.uuidString).toml",
      isDirectory: false
    )
  }

  private static func profilesDirectoryURL() throws -> URL {
    guard
      var url = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: HushWireConfigurationStore.appGroupIdentifier
      )
    else {
      throw NSError(
        domain: "com.jamie.HushWire.ProfileStore",
        code: 1,
        userInfo: [NSLocalizedDescriptionKey: "无法访问 HushWire App Group 配置容器。"]
      )
    }
    for component in profilesDirectoryComponents {
      url.appendPathComponent(component, isDirectory: true)
    }
    return url
  }
}
