import Darwin
@preconcurrency import Foundation
import HushWireCore
import Network
@preconcurrency import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider, HushWireCoreRuntimeDelegate,
  @unchecked Sendable
{
  private enum ProviderFailure {
    static func error(code: Int, description: String) -> Error {
      NSError(
        domain: "com.jamie.HushWire.PacketTunnel",
        code: code,
        userInfo: [NSLocalizedDescriptionKey: description]
      )
    }
  }

  /// Network Extension completion handlers are designed to be invoked
  /// asynchronously but are not annotated `Sendable` in the imported API.
  private final class CallbackBox<Input>: @unchecked Sendable {
    private let callback: (Input) -> Void

    init(_ callback: @escaping (Input) -> Void) {
      self.callback = callback
    }

    func call(_ input: Input) {
      callback(input)
    }
  }

  private struct PendingProtectedActivation {
    let settings: NEPacketTunnelNetworkSettings
    let plan: HushWireConfigurationPlan
    let completionHandler: CallbackBox<Data?>?
  }

  private struct PendingEndpointRouteCleanup {
    let peerName: String
    let endpoint: HushWireEndpoint
    let settings: NEPacketTunnelNetworkSettings
  }

  /// In-memory physical path signature used only to detect real underlay
  /// transitions (such as switching from Wi-Fi A to Wi-Fi B). Never logged.
  ///
  /// Relies strictly on active non-virtual physical interfaces (`getifaddrs`)
  /// rather than `NEProvider.defaultPath`, because installing `utun` routes can
  /// alter `defaultPath` attributes even while `en0` remains unchanged.
  private struct PhysicalPathFingerprint: Equatable {
    let interfaceAddresses: [String]

    init() {
      self.interfaceAddresses = Self.activePhysicalIPv4Addresses()
    }

    var satisfied: Bool {
      !interfaceAddresses.isEmpty
    }

    var interfaceLabels: [String] {
      var labels: [String] = []
      let names = Set(
        interfaceAddresses.compactMap { $0.split(separator: "=").first.map(String.init) })
      if names.contains(where: { $0.hasPrefix("en") }) { labels.append("Wi-Fi/有线") }
      if names.contains(where: { $0.hasPrefix("pdp_ip") }) { labels.append("蜂窝") }
      if labels.isEmpty, !names.isEmpty { labels.append("物理网络") }
      return labels
    }

    private static func activePhysicalIPv4Addresses() -> [String] {
      var pointer: UnsafeMutablePointer<ifaddrs>?
      guard getifaddrs(&pointer) == 0, let first = pointer else { return [] }
      defer { freeifaddrs(first) }

      let virtualPrefixes = [
        "lo", "utun", "ipsec", "ppp", "gif", "stf", "awdl", "llw", "bridge", "anpi", "ap",
      ]
      var entries = Set<String>()
      var current: UnsafeMutablePointer<ifaddrs>? = first
      while let addr = current?.pointee {
        defer { current = addr.ifa_next }
        let flags = Int32(addr.ifa_flags)
        guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0, (flags & IFF_LOOPBACK) == 0,
          let sa = addr.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET)
        else { continue }
        let name = String(cString: addr.ifa_name)
        if virtualPrefixes.contains(where: { name.hasPrefix($0) }) { continue }
        guard let ip = numericAddress(sa), !ip.hasPrefix("169.254.") else { continue }
        let mask = addr.ifa_netmask.flatMap(numericAddress) ?? ""
        entries.insert("\(name)=\(ip)/\(mask)")
      }
      return entries.sorted()
    }

    private static func numericAddress(_ sockaddrPointer: UnsafeMutablePointer<sockaddr>) -> String?
    {
      guard sockaddrPointer.pointee.sa_family == sa_family_t(AF_INET) else { return nil }
      var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      let result = getnameinfo(
        sockaddrPointer,
        socklen_t(sockaddrPointer.pointee.sa_len),
        &hostBuffer,
        socklen_t(hostBuffer.count),
        nil,
        0,
        NI_NUMERICHOST
      )
      guard result == 0 else { return nil }
      return String(cString: hostBuffer)
    }
  }

  private let workQueue = DispatchQueue(label: "com.jamie.HushWire.PacketTunnel.provider")
  private static let endpointWorker = HushWireBoundedOperation<HushWireEndpoint>(
    label: "com.jamie.HushWire.PacketTunnel.endpoint-resolver"
  )
  private let logger = Logger(subsystem: "com.jamie.HushWire", category: "PacketTunnel")
  private var core: HushWireCoreRuntime?
  private var transport: HushWireNetworkTransport?
  private var maintenanceTimer: DispatchSourceTimer?
  private var configurationDeliveryTimeout: DispatchWorkItem?
  private var protectedHandshakeTimeout: DispatchWorkItem?
  private var pendingProtectedActivation: PendingProtectedActivation?
  private var peerNames: [String] = []
  private var interfaceMetadata: HushWireInterfaceMetadata?
  private var routeMetadata: [HushWireRouteMetadata] = []
  private var networkPolicy = HushWireNetworkPolicy.hostRoutesOnly
  private var activeIPv6Policy = HushWireIPv6Policy.bypassed
  private var pendingWakeRecovery = false
  private var lastPreflightAttemptAt: DispatchTime?
  private var preflightAttemptCount = 0
  private var lastHandshakeDescription: String?
  private var recoveryDiagnostics = HushWireRecoveryDiagnostics()
  private var defaultPathObservation: NSKeyValueObservation?
  private var lastPhysicalPathFingerprint: PhysicalPathFingerprint?
  private var pathRecoveryWorkItem: DispatchWorkItem?
  private var postTransitionVerifyWorkItem: DispatchWorkItem?
  private var isApplyingRecoverySettings = false
  private var awaitingUnderlayRecoveryAuth = false {
    didSet {
      awaitingRecoveryFastFlag.withLock { $0 = awaitingUnderlayRecoveryAuth }
    }
  }
  private let awaitingRecoveryFastFlag = OSAllocatedUnfairLock(initialState: false)
  private var underlayRecoveryProbeSentAt: DispatchTime?
  private var underlayRecoveryAttemptCount = 0
  private var lastNetworkRecoveryAt: DispatchTime?
  private var activeNetworkSettings: NEPacketTunnelNetworkSettings?
  private var activeConfiguration: Data?
  private var duplicateConfigurationCompletionHandlers: [CallbackBox<Data?>] = []
  private var endpointRefreshInFlight = Set<String>()
  private var lastEndpointRefreshAttempt: [String: DispatchTime] = [:]
  private var pendingEndpointRouteCleanup: PendingEndpointRouteCleanup?
  private var awaitingConfiguration = false
  private var running = false
  private var packetFamilyFilter = HushWirePacketFamilyFilter()
  private static let configurationWorker = HushWireBoundedOperation<HushWireCoreRuntime>(
    label: "com.jamie.HushWire.PacketTunnel.configuration"
  )
  private var preparingConfiguration: Data?
  private var preparingCompletion: CallbackBox<Data?>?
  private var runtimeGeneration = UUID()
  private var activatedAt: DispatchTime?
  private static let retryNotBeforeKey = "hushwire.recovery.retry-not-before-v1"
  #if os(macOS)
    private var connectionStage = "starting"
    private var connectionError: String?
  #endif

  private func reportConnectionStage(_ stage: String, _ message: String) {
    #if os(macOS)
      connectionStage = stage
      recoveryDiagnostics.record(HushWireRedactor.redact(message))
    #endif
  }

  override func startTunnel(
    options: [String: NSObject]?,
    completionHandler: @escaping (Error?) -> Void
  ) {
    let completion = CallbackBox(completionHandler)
    let fullTunnelApproved =
      (options?[HushWireNetworkPolicy.fullTunnelApprovalOptionKey] as? NSNumber)?.boolValue == true
    workQueue.async { [weak self] in
      guard let self else { return }
      do {
        guard !running, core == nil, !awaitingConfiguration else {
          completion.call(
            ProviderFailure.error(code: 1, description: "HushWire Packet Tunnel 已经在运行。"))
          return
        }
        #if os(iOS)
          if let notBefore = UserDefaults.standard.object(forKey: Self.retryNotBeforeKey) as? Date,
            notBefore.timeIntervalSinceNow > 0, notBefore.timeIntervalSinceNow <= 30,
            !fullTunnelApproved
          {
            throw ProviderFailure.error(code: 15, description: "上次连接失败，正在等待 30 秒重试冷却；路由与 DNS 未接管。")
          }
        #endif
        runtimeGeneration = UUID()
        packetFamilyFilter = HushWirePacketFamilyFilter()
        startRecoveryDiagnostics()
        #if os(macOS)
          connectionError = nil
        #endif
        reportConnectionStage("starting", "系统扩展已启动，正在检查 VPN 策略")
        let providerConfiguration = try validatedProviderConfiguration()
        guard
          let configurationStorage =
            providerConfiguration["configurationStorage"] as? String
        else {
          throw ProviderFailure.error(
            code: 2,
            description: "VPN 配置尚未引用安全配置通道。请先在 HushWire 中导入 TOML。"
          )
        }
        #if os(iOS)
          guard
            configurationStorage == HushWireConfigurationStore.providerStorageKind
              || configurationStorage == HushWireConfigurationStore.legacyProviderStorageKind
          else {
            throw ProviderFailure.error(
              code: 2,
              description: "VPN 配置引用了不受支持的安全配置通道。请在 HushWire 中重新保存策略。"
            )
          }
        #else
          guard configurationStorage == HushWireConfigurationStore.providerStorageKind else {
            throw ProviderFailure.error(
              code: 2,
              description: "VPN 配置引用了不受支持的安全配置通道。请在 HushWire 中重新保存配置。"
            )
          }
        #endif
        let networkPolicy = try HushWireNetworkPolicy(
          providerConfiguration: providerConfiguration
        )
        guard let tunnelProtocol = self.protocolConfiguration as? NETunnelProviderProtocol else {
          throw ProviderFailure.error(code: 16, description: "VPN 协议配置不可用。")
        }
        try HushWireRoutingProtection.validate(
          tunnelProtocol, routePolicy: networkPolicy.routePolicy)
        let schemaVersion =
          (providerConfiguration["schemaVersion"] as? NSNumber)?.intValue
          ?? providerConfiguration["schemaVersion"] as? Int
        guard let schemaVersion, (2...5).contains(schemaVersion)
        else {
          throw ProviderFailure.error(code: 3, description: "VPN 配置 schemaVersion 不受支持。")
        }
        #if os(iOS)
          let onDemandStartAuthorized =
            schemaVersion >= 5
            && (providerConfiguration[
              HushWireConfigurationStore.onDemandStartAuthorizedKey
            ] as? NSNumber)?.boolValue == true
        #else
          let onDemandStartAuthorized = false
        #endif
        if networkPolicy.routePolicy == .fullTunnel {
          guard schemaVersion >= 3 else {
            throw ProviderFailure.error(
              code: 3,
              description: "默认隧道要求 schemaVersion 3 或更高版本，请重新保存 VPN 配置。"
            )
          }
          guard fullTunnelApproved || onDemandStartAuthorized else {
            throw ProviderFailure.error(
              code: 3,
              description: "默认隧道启动既没有本次确认，也没有已保存的自动连接授权。"
            )
          }
        }
        if networkPolicy.routePolicy == .splitRoutes, schemaVersion != 4 {
          throw ProviderFailure.error(
            code: 3,
            description: "自定义分流要求 schemaVersion 4，请重新保存 VPN 配置。"
          )
        }
        self.networkPolicy = networkPolicy
        awaitingConfiguration = true
        #if os(iOS)
          if configurationStorage == HushWireConfigurationStore.providerStorageKind {
            guard schemaVersion >= 5 else {
              throw ProviderFailure.error(
                code: 3,
                description: "共享 Keychain 自动启动要求 schemaVersion 5，请重新保存 VPN 配置。"
              )
            }
            guard
              let profileIDValue = providerConfiguration[
                HushWireConfigurationStore.activeProfileIDKey
              ] as? String,
              let profileID = UUID(uuidString: profileIDValue)
            else {
              throw ProviderFailure.error(code: 2, description: "VPN 配置缺少有效的当前配置 ID。")
            }
            let configuration = try HushWireConfigurationStore.load(for: profileID)
            logger.info(
              "Packet Tunnel loaded its configuration from the shared Keychain; routePolicy=\(networkPolicy.routePolicy.rawValue, privacy: .public)"
            )
            completion.call(nil)
            installConfiguration(configuration, completionHandler: nil)
            return
          }
        #endif
        // Legacy iOS and current macOS starts receive the TOML over a private
        // provider-message channel. Secrets are never accepted in start options.
        scheduleConfigurationDeliveryTimeout()
        reportConnectionStage("waiting", "等待客户端通过安全消息通道传入配置（最长 15 秒）")
        logger.info(
          "Packet Tunnel is waiting for private configuration delivery; routePolicy=\(networkPolicy.routePolicy.rawValue, privacy: .public)"
        )
        completion.call(nil)
      } catch {
        finishFailedStart(error, completionHandler: completion)
      }
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason,
    completionHandler: @escaping () -> Void
  ) {
    let completion = CallbackBox<Void> { _ in completionHandler() }
    workQueue.async { [weak self] in
      guard let self else {
        completion.call(())
        return
      }
      self.logger.info(
        "Packet Tunnel stopping; run=\(self.recoveryDiagnostics.runID.uuidString, privacy: .public) reason=\(reason.rawValue)"
      )
      self.recoveryDiagnostics.record("隧道停止，系统原因码 \(reason.rawValue)")
      self.tearDownRuntime()
      completion.call(())
    }
  }

  override func sleep(completionHandler: @escaping () -> Void) {
    let completion = CallbackBox<Void> { _ in completionHandler() }
    workQueue.async { [weak self] in
      guard let self else {
        completion.call(())
        return
      }
      self.pathRecoveryWorkItem?.cancel()
      self.pathRecoveryWorkItem = nil
      self.postTransitionVerifyWorkItem?.cancel()
      self.postTransitionVerifyWorkItem = nil
      self.recoveryDiagnostics.record("系统进入休眠")
      completion.call(())
    }
  }

  override func wake() {
    workQueue.async { [weak self] in
      guard let self, self.running else { return }
      self.recoveryDiagnostics.record("系统从休眠唤醒")
      self.beginUnderlayRecoveryHold()
      if PhysicalPathFingerprint().satisfied == false {
        self.pendingWakeRecovery = true
        self.logger.notice(
          "System woke without an active network path; deferring tunnel recovery until underlay returns"
        )
        return
      }
      self.scheduleNetworkTransitionRecovery(reason: "系统唤醒", immediate: true)
    }
  }

  override func handleAppMessage(
    _ messageData: Data,
    completionHandler: ((Data?) -> Void)?
  ) {
    let completion = completionHandler.map { CallbackBox($0) }
    workQueue.async { [weak self] in
      guard let self else {
        completion?.call(nil)
        return
      }
      guard let command = messageData.first else {
        completion?.call(self.response(ok: false, error: "空的 provider message。"))
        return
      }
      switch command {
      case 0x01:
        completion?.call(self.statusResponse())
      case 0x02:
        self.installConfiguration(
          Data(messageData.dropFirst()),
          completionHandler: completion
        )
      default:
        completion?.call(self.response(ok: false, error: "未知的 provider message。"))
      }
    }
  }

  func coreRuntime(
    _ runtime: HushWireCoreRuntime,
    sendTransport frame: Data,
    to endpoint: HushWireEndpoint,
    peerName: String
  ) {
    guard runtime === core, let transport else { return }
    transport.send(frame, to: endpoint) { [weak runtime] succeeded in
      guard succeeded, let runtime else { return }
      do {
        try runtime.recordTransportSent(peerName: peerName, byteCount: frame.count)
      } catch {
        // A completion racing with stop is expected to see a stopped runtime.
      }
    }
  }

  func coreRuntime(
    _ runtime: HushWireCoreRuntime,
    writeIPPacket packet: Data,
    from endpoint: HushWireEndpoint,
    peerName: String
  ) {
    guard runtime === core, running else { return }
    let family: Int32 = (packet.first.map { $0 >> 4 } == 6) ? AF_INET6 : AF_INET
    packetFlow.writePackets([packet], withProtocols: [NSNumber(value: family)])
  }

  func coreRuntime(
    _ runtime: HushWireCoreRuntime,
    handshakeCompletedFor peerName: String,
    endpoint: HushWireEndpoint,
    role: UInt8
  ) {
    guard runtime === core else { return }
    let roleName = role == 1 ? "initiator" : "responder"
    logger.info(
      "Handshake completed for \(peerName, privacy: .public) as \(roleName, privacy: .public)"
    )
    workQueue.async { [weak self] in
      guard let self, runtime === self.core else { return }
      self.lastHandshakeDescription = "\(peerName) · \(roleName) · \(endpoint.displayString)"
      self.recoveryDiagnostics.recordHandshake()
      self.logger.info(
        "Authenticated handshake; run=\(self.recoveryDiagnostics.runID.uuidString, privacy: .public) count=\(self.recoveryDiagnostics.handshakeCount)"
      )
      self.activatePendingProtectedConfigurationIfNeeded(peerName: peerName)
      self.finishEndpointRouteTransitionIfNeeded(peerName: peerName, endpoint: endpoint)
      self.completeUnderlayRecoveryIfAuthenticated()
    }
  }

  func coreRuntimeRebindUDP(
    _ runtime: HushWireCoreRuntime,
    peerName: String,
    silenceMilliseconds: UInt64
  ) -> Bool {
    guard runtime === core, let transport else { return false }
    logger.notice(
      "Rebinding UDP after \(silenceMilliseconds) ms without authenticated traffic from \(peerName, privacy: .public)"
    )
    let succeeded = transport.rebindUDP()
    recoveryDiagnostics.recordRebind(succeeded: succeeded, silenceMilliseconds: silenceMilliseconds)
    logger.notice(
      "UDP recovery attempt; run=\(self.recoveryDiagnostics.runID.uuidString, privacy: .public) count=\(self.recoveryDiagnostics.udpRebindAttempts) submitted=\(succeeded)"
    )
    let generation = runtimeGeneration
    workQueue.async { [weak self] in
      guard let self, self.runtimeGeneration == generation, self.running else { return }
      self.beginUnderlayRecoveryHold()
      self.underlayRecoveryProbeSentAt = .now()
      self.schedulePostTransitionVerification(generation: generation)
    }
    return succeeded
  }

  private func startRecoveryDiagnostics() {
    defaultPathObservation?.invalidate()
    defaultPathObservation = nil
    pathRecoveryWorkItem?.cancel()
    pathRecoveryWorkItem = nil
    postTransitionVerifyWorkItem?.cancel()
    postTransitionVerifyWorkItem = nil
    isApplyingRecoverySettings = false
    awaitingUnderlayRecoveryAuth = false
    underlayRecoveryProbeSentAt = nil
    underlayRecoveryAttemptCount = 0
    lastPhysicalPathFingerprint = nil
    lastNetworkRecoveryAt = nil
    recoveryDiagnostics = HushWireRecoveryDiagnostics()
    recoveryDiagnostics.record("隧道启动")
    let runID = recoveryDiagnostics.runID
    logger.notice("Packet Tunnel starting; run=\(runID.uuidString, privacy: .public)")
    defaultPathObservation = observe(\.defaultPath, options: [.initial, .new]) {
      [weak self] _, _ in
      guard let self else { return }
      self.workQueue.async { [weak self] in
        guard let self, self.defaultPathObservation != nil,
          self.recoveryDiagnostics.runID == runID
        else { return }
        self.evaluateUnderlayPath(runID: runID)
      }
    }
  }

  private func evaluateUnderlayPath(runID: UUID) {
    let fingerprint = PhysicalPathFingerprint()
    let status: HushWireNetworkPathSnapshot.Status
    if fingerprint.satisfied {
      status = .available
    } else if defaultPath?.status == .satisfiable {
      status = .requiresConnection
    } else {
      status = .unavailable
    }
    let snapshot = HushWireNetworkPathSnapshot(
      status: status, interfaces: fingerprint.interfaceLabels)
    if recoveryDiagnostics.recordPath(snapshot) {
      logger.notice(
        "Network path; run=\(runID.uuidString, privacy: .public) state=\(snapshot.description, privacy: .public)"
      )
    }
    guard let previous = lastPhysicalPathFingerprint else {
      lastPhysicalPathFingerprint = fingerprint
      return
    }
    guard fingerprint != previous || (fingerprint.satisfied && pendingWakeRecovery) else {
      return
    }
    lastPhysicalPathFingerprint = fingerprint
    if !fingerprint.satisfied {
      pendingWakeRecovery = true
      pathRecoveryWorkItem?.cancel()
      pathRecoveryWorkItem = nil
      postTransitionVerifyWorkItem?.cancel()
      postTransitionVerifyWorkItem = nil
      if running {
        let wasReasserting = reasserting
        beginUnderlayRecoveryHold()
        _ = transport?.reset()
        if !wasReasserting {
          recoveryDiagnostics.record("底层网络已断开，正在等待新网络路径就绪")
        }
      }
      return
    }
    let reason = pendingWakeRecovery ? "网络路径恢复" : "底层网络切换"
    pendingWakeRecovery = false
    if running {
      beginUnderlayRecoveryHold()
      scheduleNetworkTransitionRecovery(reason: reason, immediate: false)
    }
  }

  /// Holds `reasserting = true` until both tunnel settings are reinstalled and
  /// fresh inbound authenticated traffic arrives on the recovered underlay.
  private func beginUnderlayRecoveryHold() {
    if !awaitingUnderlayRecoveryAuth {
      awaitingUnderlayRecoveryAuth = true
      underlayRecoveryProbeSentAt = .now()
      underlayRecoveryAttemptCount = 0
    }
    if running, !reasserting {
      reasserting = true
    }
  }

  private func completeUnderlayRecoveryIfAuthenticated() {
    guard
      running,
      awaitingUnderlayRecoveryAuth,
      !pendingWakeRecovery,
      pathRecoveryWorkItem == nil,
      !isApplyingRecoverySettings,
      activeNetworkSettings != nil,
      let probeSentAt = underlayRecoveryProbeSentAt,
      let runtime = core
    else { return }

    let sinceProbeMs =
      (DispatchTime.now().uptimeNanoseconds - probeSentAt.uptimeNanoseconds) / 1_000_000
    let stats = (try? runtime.peerStatistics()) ?? []
    let allPeersVerified =
      !peerNames.isEmpty
      && peerNames.allSatisfy { name in
        guard let lastSeen = stats.first(where: { $0.peerName == name })?.lastSeenMillisecondsAgo
        else { return false }
        return lastSeen <= sinceProbeMs + 100 && lastSeen < 5_000
      }
    guard allPeersVerified else { return }

    awaitingUnderlayRecoveryAuth = false
    underlayRecoveryProbeSentAt = nil
    underlayRecoveryAttemptCount = 0
    postTransitionVerifyWorkItem?.cancel()
    postTransitionVerifyWorkItem = nil
    if reasserting {
      reasserting = false
    }
    recoveryDiagnostics.record("新网络路径已通过认证校验，隧道恢复就绪")
    logger.notice(
      "Underlay recovery verified by inbound authenticated traffic; run=\(self.recoveryDiagnostics.runID.uuidString, privacy: .public)"
    )
  }

  private func scheduleNetworkTransitionRecovery(reason: String, immediate: Bool) {
    guard running, core != nil else { return }
    pathRecoveryWorkItem?.cancel()
    postTransitionVerifyWorkItem?.cancel()
    postTransitionVerifyWorkItem = nil
    beginUnderlayRecoveryHold()
    let generation = runtimeGeneration
    let item = DispatchWorkItem { [weak self] in
      guard let self, self.runtimeGeneration == generation, self.running else { return }
      self.pathRecoveryWorkItem = nil
      self.performNetworkTransitionRecovery(reason: reason, forceFreshHandshake: false)
    }
    pathRecoveryWorkItem = item
    // Brief debounce lets DHCP / default gateway / DNS publish in SCDynamicStore.
    let delay: DispatchTimeInterval = immediate ? .milliseconds(300) : .milliseconds(500)
    workQueue.asyncAfter(deadline: .now() + delay, execute: item)
  }

  private func performNetworkTransitionRecovery(reason: String, forceFreshHandshake: Bool) {
    guard running, core != nil else { return }
    if isApplyingRecoverySettings {
      scheduleNetworkTransitionRecovery(reason: reason, immediate: false)
      return
    }
    let currentFingerprint = PhysicalPathFingerprint()
    lastPhysicalPathFingerprint = currentFingerprint
    if !currentFingerprint.satisfied {
      pendingWakeRecovery = true
      beginUnderlayRecoveryHold()
      return
    }
    let now = DispatchTime.now()
    if let last = lastNetworkRecoveryAt {
      let elapsedNs = now.uptimeNanoseconds - last.uptimeNanoseconds
      if elapsedNs < 2_000_000_000 {
        let remainingMs = Int((2_000_000_000 - elapsedNs) / 1_000_000) + 100
        pathRecoveryWorkItem?.cancel()
        let generation = runtimeGeneration
        let deferred = DispatchWorkItem { [weak self] in
          guard let self, self.runtimeGeneration == generation, self.running else { return }
          self.pathRecoveryWorkItem = nil
          self.performNetworkTransitionRecovery(
            reason: reason, forceFreshHandshake: forceFreshHandshake)
        }
        pathRecoveryWorkItem = deferred
        workQueue.asyncAfter(deadline: .now() + .milliseconds(remainingMs), execute: deferred)
        return
      }
    }
    lastNetworkRecoveryAt = now
    lastEndpointRefreshAttempt.removeAll()
    beginUnderlayRecoveryHold()
    underlayRecoveryAttemptCount += 1

    let generation = runtimeGeneration
    recoveryDiagnostics.record("检测到\(reason)，正在重新绑定物理接口并校验加密链路")
    logger.notice(
      "Recovering tunnel after underlay change; run=\(self.recoveryDiagnostics.runID.uuidString, privacy: .public) reason=\(reason, privacy: .public) attempt=\(self.underlayRecoveryAttemptCount) freshHandshake=\(forceFreshHandshake)"
    )

    let refreshedSettings = buildCurrentNetworkSettings() ?? activeNetworkSettings
    guard let settings = refreshedSettings else {
      isApplyingRecoverySettings = false
      resetTransportAndSendRecoveryTraffic(
        generation: generation, forceFreshHandshake: forceFreshHandshake)
      schedulePostTransitionVerification(generation: generation)
      return
    }

    // With `/1` longest-prefix-match routes installed on `utun`, macOS
    // `nesessionmanager` evaluates the generic default path as virtual and sets
    // `primaryPhysicalInterface = nil`. After a Wi-Fi transition revokes the old
    // `en0` scope, `NESMVPNSession` remains in `applyFallbackTunnelDataPolicies`
    // (`Path was denied by NECP policy`) unless `/1` default routes are briefly
    // lifted so `configd` / `nesessionmanager` promote the new physical
    // interface (`interface en0 is now available`) and install `scopedInterface`.
    //
    // Drop any stale `.waiting` socket first so it cannot wake mid-rebind and
    // race with our clean recovery socket, and prefer `buildPhysicalScopingSettings`
    // so `utun`'s IPv4 address and encrypted DNS stay pinned without exposing
    // queries to local ISP resolvers.
    _ = transport?.reset()
    isApplyingRecoverySettings = true
    reasserting = true
    let scopingSettings = buildPhysicalScopingSettings()
    setTunnelNetworkSettings(scopingSettings) { [weak self] clearError in
      guard let self else { return }
      self.workQueue.async {
        guard self.runtimeGeneration == generation, self.running else { return }
        if let clearError {
          let detail = HushWireRedactor.redact(clearError.localizedDescription)
          self.logger.error(
            "Applying physical scoping tunnel settings failed: \(detail, privacy: .public)"
          )
        } else {
          self.activeNetworkSettings = nil
        }
        self.waitForPhysicalScopeAndReinstall(
          settings: settings,
          reason: reason,
          forceFreshHandshake: forceFreshHandshake,
          generation: generation,
          elapsedMilliseconds: 0,
          usedNilFallback: scopingSettings == nil
        )
      }
    }
  }

  private func waitForPhysicalScopeAndReinstall(
    settings: NEPacketTunnelNetworkSettings,
    reason: String,
    forceFreshHandshake: Bool,
    generation: UUID,
    elapsedMilliseconds: Int,
    usedNilFallback: Bool
  ) {
    guard runtimeGeneration == generation, running else { return }
    if !PhysicalPathFingerprint().satisfied {
      isApplyingRecoverySettings = false
      pendingWakeRecovery = true
      beginUnderlayRecoveryHold()
      // Reinstall fail-closed settings while waiting for a physical interface.
      setTunnelNetworkSettings(settings) { [weak self] error in
        guard let self else { return }
        self.workQueue.async {
          guard self.runtimeGeneration == generation, self.running else { return }
          if error == nil { self.activeNetworkSettings = settings }
        }
      }
      return
    }

    // If non-nil scoping settings did not yield `defaultPath.status == .satisfied`
    // within 300ms, fall back once to `nil` for 200ms to guarantee NECP rebind.
    if !usedNilFallback, elapsedMilliseconds >= 300, defaultPath?.status != .satisfied {
      setTunnelNetworkSettings(nil) { [weak self] _ in
        guard let self else { return }
        self.workQueue.async {
          guard self.runtimeGeneration == generation, self.running else { return }
          self.activeNetworkSettings = nil
          self.waitForPhysicalScopeAndReinstall(
            settings: settings,
            reason: reason,
            forceFreshHandshake: forceFreshHandshake,
            generation: generation,
            elapsedMilliseconds: elapsedMilliseconds,
            usedNilFallback: true
          )
        }
      }
      return
    }

    let minWaitMs = usedNilFallback ? 200 : 150
    let maxWaitMs = usedNilFallback ? 550 : 300
    let scopeReady = elapsedMilliseconds >= minWaitMs && defaultPath?.status == .satisfied
    if !scopeReady, elapsedMilliseconds < maxWaitMs {
      let stepMs = elapsedMilliseconds == 0 ? 150 : 50
      workQueue.asyncAfter(deadline: .now() + .milliseconds(stepMs)) { [weak self] in
        self?.waitForPhysicalScopeAndReinstall(
          settings: settings,
          reason: reason,
          forceFreshHandshake: forceFreshHandshake,
          generation: generation,
          elapsedMilliseconds: elapsedMilliseconds + stepMs,
          usedNilFallback: usedNilFallback
        )
      }
      return
    }

    // Open a single clean scoped `NWConnection` and transmit the recovery probe
    // or Noise handshake while `NESMVPNSession` has `primaryPhysicalInterface` active.
    resetTransportAndSendRecoveryTraffic(
      generation: generation, forceFreshHandshake: forceFreshHandshake)

    workQueue.asyncAfter(deadline: .now() + .milliseconds(50)) { [weak self] in
      guard let self, self.runtimeGeneration == generation, self.running else { return }
      self.setTunnelNetworkSettings(settings) { [weak self] error in
        guard let self else { return }
        self.workQueue.async {
          guard self.runtimeGeneration == generation, self.running else { return }
          self.isApplyingRecoverySettings = false
          if let error {
            let detail = HushWireRedactor.redact(error.localizedDescription)
            self.logger.error(
              "Reapplying tunnel network settings after \(reason, privacy: .public) failed: \(detail, privacy: .public)"
            )
          } else {
            self.activeNetworkSettings = settings
          }
          self.completeUnderlayRecoveryIfAuthenticated()
          if self.awaitingUnderlayRecoveryAuth {
            self.schedulePostTransitionVerification(generation: generation)
          }
        }
      }
    }
  }

  private func resetTransportAndSendRecoveryTraffic(
    generation: UUID,
    forceFreshHandshake: Bool
  ) {
    guard runtimeGeneration == generation, running, let runtime = core else { return }
    underlayRecoveryProbeSentAt = .now()
    _ = transport?.reset()
    for peerName in peerNames {
      do {
        if forceFreshHandshake {
          _ = try runtime.invalidatePeer(peerName: peerName)
          try runtime.initiateHandshake(peerName: peerName)
        } else {
          try runtime.sendKeepaliveProbe(peerName: peerName)
        }
      } catch {
        let detail = HushWireRedactor.redact(error.localizedDescription)
        logger.error(
          "Failed to send post-transition recovery traffic for \(peerName, privacy: .public): \(detail, privacy: .public)"
        )
      }
    }
  }

  private func buildCurrentNetworkSettings() -> NEPacketTunnelNetworkSettings? {
    guard
      pendingEndpointRouteCleanup == nil,
      let interface = interfaceMetadata,
      let plan = try? HushWireConfigurationPolicy.plan(
        interface: interface,
        routes: routeMetadata,
        networkPolicy: networkPolicy
      )
    else {
      return nil
    }
    return makeNetworkSettings(interface: interface, routes: routeMetadata, plan: plan)
  }

  /// Minimal settings applied briefly (~150-300ms) during physical interface
  /// transitions so `nesessionmanager` sees the physical default route
  /// (`0.0.0.0/0 -> en0`) and updates `scopedInterface`, while preserving the
  /// tunnel's IPv4 address (keeping existing browser sockets alive) and keeping
  /// `DNSSettings` pinned to the tunnel (preventing ISP DNS cache poisoning).
  private func buildPhysicalScopingSettings() -> NEPacketTunnelNetworkSettings? {
    guard
      pendingEndpointRouteCleanup == nil,
      let interface = interfaceMetadata,
      !routeMetadata.isEmpty,
      let plan = try? HushWireConfigurationPolicy.plan(
        interface: interface,
        routes: routeMetadata,
        networkPolicy: networkPolicy
      )
    else {
      return nil
    }
    let tunnelEndpoint =
      routeMetadata.first { $0.routeKind == .included }?.endpoint.host
      ?? routeMetadata[0].endpoint.host
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelEndpoint)
    let ipv4 = NEIPv4Settings(addresses: [interface.address], subnetMasks: ["255.255.255.255"])
    let excludedSet = Set(plan.excludedRoutes.map(\.network))
    ipv4.includedRoutes = plan.dnsServers.compactMap { server -> NEIPv4Route? in
      guard IPv4Address(server) != nil, !excludedSet.contains(server) else { return nil }
      return NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255")
    }
    ipv4.excludedRoutes = plan.excludedRoutes.map {
      NEIPv4Route(destinationAddress: $0.network, subnetMask: $0.subnetMask)
    }
    settings.ipv4Settings = ipv4
    if !plan.dnsServers.isEmpty {
      let dns = NEDNSSettings(servers: plan.dnsServers)
      dns.matchDomains = [""]
      dns.matchDomainsNoSearch = true
      settings.dnsSettings = dns
    }
    settings.mtu = NSNumber(value: interface.mtu)
    return settings
  }

  /// Periodically verify after a network transition that authenticated inbound
  /// traffic resumed on the new route. If the transport was still denied by
  /// NECP (`!hasReadyConnection`), rerun the full physical-scope rebind; if the
  /// socket is ready but the probe or remote Noise session was lost, rotate to
  /// a fresh UDP socket and initiate a fresh Noise handshake until verified.
  private func schedulePostTransitionVerification(generation: UUID) {
    postTransitionVerifyWorkItem?.cancel()
    let verifyItem = DispatchWorkItem { [weak self] in
      guard
        let self,
        self.runtimeGeneration == generation,
        self.running,
        !self.pendingWakeRecovery,
        self.pathRecoveryWorkItem == nil,
        !self.isApplyingRecoverySettings
      else { return }
      self.postTransitionVerifyWorkItem = nil
      self.completeUnderlayRecoveryIfAuthenticated()
      guard self.awaitingUnderlayRecoveryAuth else { return }
      guard PhysicalPathFingerprint().satisfied else {
        self.pendingWakeRecovery = true
        self.beginUnderlayRecoveryHold()
        return
      }

      if self.transport?.hasReadyConnection == true {
        self.logger.notice(
          "No inbound authenticated traffic 2.5s after recovery attempt; rotating socket and initiating fresh handshake"
        )
        self.resetTransportAndSendRecoveryTraffic(
          generation: generation, forceFreshHandshake: true)
        self.schedulePostTransitionVerification(generation: generation)
      } else {
        self.logger.notice(
          "Transport still waiting for NECP physical interface scope; rerunning full interface rebind and fresh handshake"
        )
        self.performNetworkTransitionRecovery(
          reason: "重试物理接口绑定", forceFreshHandshake: true)
      }
    }
    postTransitionVerifyWorkItem = verifyItem
    workQueue.asyncAfter(deadline: .now() + .milliseconds(2_500), execute: verifyItem)
  }

  private func validatedProviderConfiguration() throws -> [String: Any] {
    guard
      let tunnelProtocol = protocolConfiguration as? NETunnelProviderProtocol,
      let configuration = tunnelProtocol.providerConfiguration
    else {
      throw ProviderFailure.error(code: 4, description: "HushWire VPN 配置不存在。")
    }
    return configuration
  }

  private func installConfiguration(
    _ configuration: Data,
    completionHandler: CallbackBox<Data?>?
  ) {
    do {
      if let activeConfiguration {
        guard activeConfiguration == configuration else {
          finishFailedConfiguration(
            ProviderFailure.error(
              code: 9,
              description: "收到与当前会话不一致的配置；隧道已安全停止，请重新连接。"
            ),
            completionHandler: completionHandler
          )
          return
        }
        if running {
          logger.info("Ignoring an identical duplicate configuration delivery")
          completionHandler?.call(response(ok: true))
        } else if let completionHandler {
          logger.info("Coalescing an identical configuration delivery during startup")
          duplicateConfigurationCompletionHandlers.append(completionHandler)
        }
        return
      }
      guard awaitingConfiguration, !running, core == nil else {
        throw ProviderFailure.error(code: 9, description: "隧道配置已经安装。")
      }
      guard !configuration.isEmpty, configuration.count <= 1_048_576 else {
        throw ProviderFailure.error(code: 10, description: "临时配置为空或超过 1 MiB。")
      }
      configurationDeliveryTimeout?.cancel()
      configurationDeliveryTimeout = nil
      if let preparingConfiguration {
        guard preparingConfiguration == configuration else {
          throw ProviderFailure.error(code: 9, description: "正在准备另一份配置，拒绝覆盖。")
        }
        if let completionHandler {
          duplicateConfigurationCompletionHandlers.append(completionHandler)
        }
        return
      }
      preparingConfiguration = configuration
      reportConnectionStage("preparing", "已收到配置，正在校验并解析服务器地址（最长 10 秒）")
      preparingCompletion = completionHandler
      let generation = runtimeGeneration
      Self.configurationWorker.execute(
        timeout: 10,
        operation: {
          try HushWireCoreRuntime(configuration: configuration)
        }
      ) { [weak self] result in
        guard let self else { return }
        self.workQueue.async {
          guard self.runtimeGeneration == generation, self.awaitingConfiguration else { return }
          self.preparingConfiguration = nil
          self.preparingCompletion = nil
          switch result {
          case .success(let runtime):
            self.installPreparedRuntime(
              runtime, configuration: configuration, completionHandler: completionHandler)
          case .failure(let error):
            self.finishFailedConfiguration(error, completionHandler: completionHandler)
          }
        }
      }
    } catch {
      finishFailedConfiguration(error, completionHandler: completionHandler)
    }
  }

  private func installPreparedRuntime(
    _ runtime: HushWireCoreRuntime, configuration: Data, completionHandler: CallbackBox<Data?>?
  ) {
    do {
      let interface = try runtime.interfaceMetadata()
      let routes = try runtime.routes()
      let configurationPlan = try HushWireConfigurationPolicy.plan(
        interface: interface,
        routes: routes,
        networkPolicy: networkPolicy
      )

      let networkTransport = HushWireNetworkTransport(
        mode: interface.transport,
        frameHandler: { [weak self] frame, endpoint in
          self?.receiveTransport(frame, source: endpoint)
        },
        eventHandler: { [weak self] message in
          self?.logger.info("\(message, privacy: .public)")
        },
        pathChangeHandler: { [weak self] reason in
          guard let self else { return }
          self.workQueue.async {
            guard self.running else { return }
            self.scheduleNetworkTransitionRecovery(reason: reason, immediate: false)
          }
        },
        readyAfterWaitingHandler: { [weak self] in
          guard let self else { return }
          self.workQueue.async {
            guard self.running, self.awaitingUnderlayRecoveryAuth, let runtime = self.core else {
              return
            }
            self.underlayRecoveryProbeSentAt = .now()
            for peerName in self.peerNames {
              try? runtime.sendKeepaliveProbe(peerName: peerName)
            }
          }
        }
      )
      runtime.delegate = self
      try runtime.start()

      activeConfiguration = configuration
      core = runtime
      transport = networkTransport
      interfaceMetadata = interface
      routeMetadata = routes
      peerNames = Array(Set(routes.map(\.peerName))).sorted()
      activeIPv6Policy = configurationPlan.ipv6Policy
      packetFamilyFilter.allowIPv6 = (configurationPlan.ipv6Policy == .tunneled)

      let settings = makeNetworkSettings(
        interface: interface,
        routes: routes,
        plan: configurationPlan
      )
      if networkPolicy.routePolicy.requiresAuthenticatedPreflight {
        pendingProtectedActivation = PendingProtectedActivation(
          settings: settings,
          plan: configurationPlan,
          completionHandler: completionHandler
        )
        lastPreflightAttemptAt = .now()
        preflightAttemptCount = 1
        startMaintenanceTimer()
        scheduleProtectedHandshakeTimeout()
        reportConnectionStage("authenticating", "正在等待服务器认证握手（最长 15 秒）；尚未安装路由和 DNS")
        logger.info(
          "Protected network policy is waiting for an authenticated preflight handshake before routes or DNS are installed; routePolicy=\(self.networkPolicy.routePolicy.rawValue, privacy: .public)"
        )
        startInitialHandshakes()
      } else {
        activateConfiguration(
          settings: settings,
          plan: configurationPlan,
          completionHandler: completionHandler,
          handshakeAlreadyStarted: false
        )
      }
    } catch {
      finishFailedConfiguration(error, completionHandler: completionHandler)
    }
  }

  private func activatePendingProtectedConfigurationIfNeeded(peerName: String) {
    guard
      peerNames.contains(peerName),
      let pending = pendingProtectedActivation
    else { return }
    pendingProtectedActivation = nil
    lastPreflightAttemptAt = nil
    preflightAttemptCount = 0
    pendingWakeRecovery = false
    protectedHandshakeTimeout?.cancel()
    protectedHandshakeTimeout = nil
    logger.info(
      "Authenticated preflight completed for \(peerName, privacy: .public); installing routes and DNS for \(self.networkPolicy.routePolicy.rawValue, privacy: .public)"
    )
    activateConfiguration(
      settings: pending.settings,
      plan: pending.plan,
      completionHandler: pending.completionHandler,
      handshakeAlreadyStarted: true
    )
  }

  private func activateConfiguration(
    settings: NEPacketTunnelNetworkSettings,
    plan: HushWireConfigurationPlan,
    completionHandler: CallbackBox<Data?>?,
    handshakeAlreadyStarted: Bool
  ) {
    let generation = runtimeGeneration
    reportConnectionStage("installing", "正在向 macOS 应用隧道路由和 DNS")
    setTunnelNetworkSettings(settings) { [weak self] error in
      guard let self else { return }
      self.workQueue.async {
        guard self.runtimeGeneration == generation, self.core != nil else { return }
        if let error {
          self.finishFailedConfiguration(error, completionHandler: completionHandler)
          return
        }
        self.awaitingConfiguration = false
        self.running = true
        self.activeNetworkSettings = settings
        self.reportConnectionStage("ready", "隧道网络设置已应用，接口就绪")
        switch plan.ipv6Policy {
        case .blocked:
          self.recoveryDiagnostics.record("IPv6 默认路由已接管；IPv6 数据包仅丢弃，不转发。断开后恢复系统网络。")
        case .tunneled:
          self.recoveryDiagnostics.record("双栈 IPv6 隧道已启用；IPv6 流量将通过加密隧道转发。断开后恢复系统网络。")
        case .bypassed:
          break
        }
        self.activatedAt = .now()
        self.awaitingUnderlayRecoveryAuth = false
        self.underlayRecoveryProbeSentAt = nil
        self.underlayRecoveryAttemptCount = 0
        self.reasserting = false
        self.beginPacketRead()
        self.startMaintenanceTimer()
        if !handshakeAlreadyStarted {
          self.startInitialHandshakes()
        }
        self.logger.info(
          "Packet Tunnel configured; routePolicy=\(self.networkPolicy.routePolicy.rawValue, privacy: .public) includedRoutes=\(plan.includedRoutes.count) excludedRoutes=\(plan.excludedRoutes.count) dnsServers=\(plan.dnsServers.count)"
        )
        let successResponse = self.response(ok: true)
        completionHandler?.call(successResponse)
        let duplicateCompletions = self.duplicateConfigurationCompletionHandlers
        self.duplicateConfigurationCompletionHandlers = []
        for duplicateCompletion in duplicateCompletions {
          duplicateCompletion.call(successResponse)
        }
      }
    }
  }

  private func scheduleProtectedHandshakeTimeout() {
    protectedHandshakeTimeout?.cancel()
    let timeout = DispatchWorkItem { [weak self] in
      guard let self, let pending = self.pendingProtectedActivation else { return }
      self.pendingProtectedActivation = nil
      self.protectedHandshakeTimeout = nil
      let error = ProviderFailure.error(
        code: 11,
        description: "认证预握手在 15 秒内未完成；隧道路由和 DNS 均未修改。"
      )
      self.finishFailedConfiguration(error, completionHandler: pending.completionHandler)
    }
    protectedHandshakeTimeout = timeout
    workQueue.asyncAfter(deadline: .now() + 15, execute: timeout)
  }

  private func scheduleConfigurationDeliveryTimeout() {
    configurationDeliveryTimeout?.cancel()
    let timeout = DispatchWorkItem { [weak self] in
      guard
        let self,
        self.awaitingConfiguration,
        self.activeConfiguration == nil
      else { return }
      self.configurationDeliveryTimeout = nil
      let error = ProviderFailure.error(
        code: 12,
        description: "15 秒内未收到安全隧道配置；Packet Tunnel 已自动停止。"
      )
      self.finishFailedConfiguration(error, completionHandler: nil)
    }
    configurationDeliveryTimeout = timeout
    workQueue.asyncAfter(deadline: .now() + 15, execute: timeout)
  }

  private func statusResponse() -> Data? {
    let statistics = (try? core?.peerStatistics()) ?? []
    let peers: [[String: Any]] = statistics.map { stats in
      let route = routeMetadata.first(where: { $0.peerName == stats.peerName })
      let recoveryTimeout =
        route.flatMap { route in
          interfaceMetadata.map {
            endpointRecoveryTimeoutMilliseconds(route: route, transport: $0.transport)
          }
        } ?? 0
      var value: [String: Any] = [
        "name": stats.peerName,
        "txBytes": stats.txBytes,
        "rxBytes": stats.rxBytes,
        "recoveryTimeoutMilliseconds": recoveryTimeout,
        "isStale": recoveryTimeout > 0
          && (stats.lastSeenMillisecondsAgo ?? 0) >= recoveryTimeout,
        "endpointRefreshInFlight": endpointRefreshInFlight.contains(stats.peerName),
      ]
      if let lastSeen = stats.lastSeenMillisecondsAgo {
        value["lastSeenMillisecondsAgo"] = lastSeen
      }
      if let endpoint = stats.endpoint {
        value["endpoint"] = endpoint.displayString
      }
      return value
    }
    var value: [String: Any] = [
      "ok": true,
      "abiVersion": hw_core_abi_version(),
      "coreVersion": String(cString: hw_core_version_string()),
      "packetFlowEnabled": true,
      "awaitingConfiguration": awaitingConfiguration,
      "configurationInstalled": activeConfiguration != nil,
      "running": running,
      "routePolicy": networkPolicy.routePolicy.rawValue,
      "ipv6Policy": activeIPv6Policy.rawValue,
      "ipv6PolicyActive": running,
      "ipv6DroppedPackets": packetFamilyFilter.ipv6DroppedPackets,
      "ipv6DroppedBytes": packetFamilyFilter.ipv6DroppedBytes,
      "dnsServers": networkPolicy.dnsServers,
      "interface": interfaceMetadata?.cidr ?? "",
      "transport": interfaceMetadata?.transport.title ?? "",
      "routes": routeMetadata.filter { $0.routeKind == .included }.map(\.cidr),
      "excludedRoutes": routeMetadata.filter { $0.routeKind == .excluded }.map(\.cidr),
      "lastHandshake": lastHandshakeDescription ?? "",
      "peers": peers,
    ]
    if let encoded = try? JSONEncoder().encode(recoveryDiagnostics),
      let diagnostics = try? JSONSerialization.jsonObject(with: encoded)
    {
      value["recoveryDiagnostics"] = diagnostics
    }
    #if os(macOS)
      value["connectionStage"] = connectionStage
      value["connectionError"] = connectionError
    #endif
    return try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
  }

  private func response(ok: Bool, error: String? = nil) -> Data? {
    var value: [String: Any] = ["ok": ok]
    if let error { value["error"] = error }
    return try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
  }

  private func makeNetworkSettings(
    interface: HushWireInterfaceMetadata,
    routes: [HushWireRouteMetadata],
    plan: HushWireConfigurationPlan,
    additionalExcludedRoutes: [HushWireIPv4RouteSpec] = []
  ) -> NEPacketTunnelNetworkSettings {
    HushWirePacketTunnelSettings.make(
      interface: interface, routes: routes, plan: plan,
      additionalExcludedRoutes: additionalExcludedRoutes)
  }

  private func beginPacketRead() {
    guard running else { return }
    packetFlow.readPackets { [weak self] packets, protocols in
      guard let self else { return }
      self.workQueue.async {
        guard self.running else { return }
        // Drop outbound application packets while underlay recovery is not yet
        // verified so they cannot create premature `.waiting` flows or dump
        // multi-megabyte high-cwnd bursts onto a newly joined lower-rate link.
        if self.awaitingUnderlayRecoveryAuth || self.pendingWakeRecovery
          || self.isApplyingRecoverySettings
        {
          self.beginPacketRead()
          return
        }
        let hadIPv6Drops = self.packetFamilyFilter.ipv6DroppedPackets > 0
        for (packet, protocolNumber) in zip(packets, protocols) {
          guard self.packetFamilyFilter.shouldSubmitToCore(
            family: protocolNumber.int32Value, byteCount: packet.count
          ) else { continue }
          do {
            try self.core?.submitOutboundIP(packet)
          } catch {
            self.logger.error("Core rejected outbound IP packet: \(error.localizedDescription)")
          }
        }
        if !hadIPv6Drops, self.packetFamilyFilter.ipv6DroppedPackets > 0 {
          // Log once per session, never per packet or with destination/payload data.
          self.logger.notice(
            "IPv6 packets explicitly dropped: IPv6 forwarding is unsupported; see drop counters in diagnostics"
          )
        }
        self.beginPacketRead()
      }
    }
  }

  private func receiveTransport(_ frame: Data, source: HushWireEndpoint) {
    do {
      try core?.submitInboundTransport(frame, source: source)
      if awaitingRecoveryFastFlag.withLock({ $0 }) {
        workQueue.async { [weak self] in
          guard let self, self.running, self.awaitingUnderlayRecoveryAuth else { return }
          self.completeUnderlayRecoveryIfAuthenticated()
        }
      }
    } catch {
      let detail = HushWireRedactor.redact(error.localizedDescription)
      logger.error("Core rejected inbound transport frame: \(detail, privacy: .public)")
    }
  }

  private func startInitialHandshakes() {
    guard let core else { return }
    for peerName in peerNames {
      do {
        try core.initiateHandshake(peerName: peerName)
      } catch {
        logger.error(
          "Could not initiate handshake for \(peerName, privacy: .public): \(error.localizedDescription)"
        )
      }
    }
  }

  private func startMaintenanceTimer() {
    guard maintenanceTimer == nil else { return }
    let timer = DispatchSource.makeTimerSource(queue: workQueue)
    timer.schedule(deadline: .now() + 1, repeating: 1, leeway: .milliseconds(100))
    timer.setEventHandler { [weak self] in
      guard
        let self,
        self.running || self.pendingProtectedActivation != nil,
        let core = self.core
      else { return }
      do {
        if self.running {
          self.evaluateUnderlayPath(runID: self.recoveryDiagnostics.runID)
        }
        if self.pendingProtectedActivation != nil {
          self.retryPreflightHandshakeIfNeeded(runtime: core)
        }
        if self.evaluateRecoveryDeadline(runtime: core) { return }
        try core.tick()
        self.refreshDynamicEndpointsIfNeeded(runtime: core)
      } catch {
        let detail = HushWireRedactor.redact(error.localizedDescription)
        self.logger.error("Session maintenance failed: \(detail, privacy: .public)")
      }
    }
    maintenanceTimer = timer
    timer.resume()
  }

  /// During the 15-second preflight window, rotate the local socket and
  /// handshake identifier every 3 seconds if no response arrives. This avoids
  /// spending the entire timeout stuck on a colliding handshake ID or a bad
  /// NAT port mapping.
  private func retryPreflightHandshakeIfNeeded(runtime: HushWireCoreRuntime) {
    guard pendingProtectedActivation != nil, let lastAttempt = lastPreflightAttemptAt else {
      return
    }
    let elapsedNanoseconds = DispatchTime.now().uptimeNanoseconds - lastAttempt.uptimeNanoseconds
    guard elapsedNanoseconds >= 3_000_000_000 else { return }
    lastPreflightAttemptAt = .now()
    preflightAttemptCount += 1
    _ = transport?.reset()
    for peerName in peerNames {
      do {
        _ = try runtime.invalidatePeer(peerName: peerName)
        try runtime.initiateHandshake(peerName: peerName)
      } catch {
        let detail = HushWireRedactor.redact(error.localizedDescription)
        logger.error(
          "Preflight handshake retry \(self.preflightAttemptCount) failed for \(peerName, privacy: .public): \(detail, privacy: .public)"
        )
      }
    }
    logger.notice(
      "Retrying preflight handshake with fresh socket and handshake ID; attempt=\(self.preflightAttemptCount)"
    )
  }

  /// Returns true after terminal failure. Merely changing reasserting or an
  /// app label does not uninstall DNS; cancelTunnelWithError ends the tunnel.
  private func evaluateRecoveryDeadline(runtime: HushWireCoreRuntime) -> Bool {
    guard running, let activatedAt, let interface = interfaceMetadata else { return false }
    let elapsed = (DispatchTime.now().uptimeNanoseconds - activatedAt.uptimeNanoseconds) / 1_000_000
    let statistics = (try? runtime.peerStatistics()) ?? []
    var recovering = false
    for name in peerNames {
      guard let route = routeMetadata.first(where: { $0.peerName == name }) else { continue }
      let silence =
        statistics.first(where: { $0.peerName == name })?.lastSeenMillisecondsAgo ?? elapsed
      let timeout = endpointRecoveryTimeoutMilliseconds(
        route: route, transport: interface.transport)
      switch HushWireTunnelRecoveryPolicy.evaluate(
        silenceMilliseconds: silence, timeoutMilliseconds: timeout)
      {
      case .healthy: break
      case .recovering: recovering = true
      case .disconnect:
        let message = "认证超时且 30 秒恢复窗口已耗尽，停止 VPN 并释放路由和 DNS。"
        recoveryDiagnostics.record(message)
        logger.error(
          "Recovery deadline reached; run=\(self.recoveryDiagnostics.runID.uuidString, privacy: .public) peer=\(name, privacy: .public) silenceMs=\(silence)"
        )
        finishFailedConfiguration(
          ProviderFailure.error(code: 16, description: message), completionHandler: nil)
        return true
      }
    }
    if awaitingUnderlayRecoveryAuth {
      completeUnderlayRecoveryIfAuthenticated()
    }
    let shouldReassert =
      recovering
      || awaitingUnderlayRecoveryAuth
      || pendingWakeRecovery
      || pathRecoveryWorkItem != nil
      || isApplyingRecoverySettings
    if reasserting != shouldReassert {
      reasserting = shouldReassert
      if recovering {
        recoveryDiagnostics.record("进入有时限的自动恢复")
      } else if !shouldReassert {
        recoveryDiagnostics.record("认证流量恢复，退出恢复状态")
      }
    }
    return false
  }

  private func refreshDynamicEndpointsIfNeeded(runtime: HushWireCoreRuntime) {
    guard running, let transportKind = interfaceMetadata?.transport else { return }
    let statistics = (try? runtime.peerStatistics()) ?? []
    let statisticsByPeer = Dictionary(uniqueKeysWithValues: statistics.map { ($0.peerName, $0) })
    var scheduledPeers = Set<String>()
    let now = DispatchTime.now()

    for route in routeMetadata {
      guard
        scheduledPeers.insert(route.peerName).inserted,
        route.configuredEndpoint != route.endpoint.displayString,
        let lastSeen = statisticsByPeer[route.peerName]?.lastSeenMillisecondsAgo
      else { continue }
      let timeout = endpointRecoveryTimeoutMilliseconds(route: route, transport: transportKind)
      guard timeout > 0, lastSeen >= timeout else { continue }
      guard !endpointRefreshInFlight.contains(route.peerName) else { continue }
      if let lastAttempt = lastEndpointRefreshAttempt[route.peerName],
        now.uptimeNanoseconds - lastAttempt.uptimeNanoseconds < 15_000_000_000
      {
        continue
      }

      endpointRefreshInFlight.insert(route.peerName)
      lastEndpointRefreshAttempt[route.peerName] = now
      resolveEndpoint(route.peerName, runtime: runtime)
    }
  }

  private func resolveEndpoint(_ peerName: String, runtime: HushWireCoreRuntime) {
    let generation = runtimeGeneration
    Self.endpointWorker.execute(
      timeout: 8,
      operation: {
        try runtime.resolvePeerEndpoint(peerName: peerName)
      }
    ) { [weak self, weak runtime] result in
      guard let self, let runtime else { return }
      self.workQueue.async {
        guard self.runtimeGeneration == generation, runtime === self.core else {
          return
        }
        switch result {
        case .success(let endpoint):
          self.applyResolvedEndpoint(endpoint, peerName: peerName, runtime: runtime)
        case .failure(let error):
          self.endpointRefreshInFlight.remove(peerName)
          self.logger.error(
            "Could not refresh endpoint for \(peerName, privacy: .public): \(error.localizedDescription, privacy: .public)"
          )
        }
      }
    }
  }

  private func applyResolvedEndpoint(
    _ endpoint: HushWireEndpoint,
    peerName: String,
    runtime: HushWireCoreRuntime
  ) {
    endpointRefreshInFlight.remove(peerName)
    guard runtime === core, running, let interface = interfaceMetadata else { return }
    guard let currentRoute = routeMetadata.first(where: { $0.peerName == peerName }) else { return }
    guard currentRoute.endpoint != endpoint else { return }
    guard peerIsStale(peerName, runtime: runtime) else { return }

    do {
      let updatedRoutes = routeMetadata.map { route in
        route.peerName == peerName ? route.replacingEndpoint(endpoint) : route
      }
      let updatedPlan = try HushWireConfigurationPolicy.plan(
        interface: interface,
        routes: updatedRoutes,
        networkPolicy: networkPolicy
      )
      let finalSettings = makeNetworkSettings(
        interface: interface,
        routes: updatedRoutes,
        plan: updatedPlan
      )

      guard networkPolicy.routePolicy.requiresAuthenticatedPreflight else {
        activateResolvedEndpoint(
          endpoint,
          peerName: peerName,
          runtime: runtime,
          routes: updatedRoutes,
          finalSettings: nil
        )
        return
      }

      let oldEndpointException = HushWireIPv4RouteSpec(
        network: currentRoute.endpoint.host,
        prefixLength: 32
      )
      let transitionSettings = makeNetworkSettings(
        interface: interface,
        routes: updatedRoutes,
        plan: updatedPlan,
        additionalExcludedRoutes: [oldEndpointException]
      )
      setTunnelNetworkSettings(transitionSettings) { [weak self, weak runtime] error in
        guard let self, let runtime else { return }
        self.workQueue.async {
          guard runtime === self.core, self.running else { return }
          if let error {
            self.logger.error(
              "Could not protect refreshed endpoint route for \(peerName, privacy: .public): \(error.localizedDescription)"
            )
            return
          }
          self.activeNetworkSettings = transitionSettings
          self.activateResolvedEndpoint(
            endpoint,
            peerName: peerName,
            runtime: runtime,
            routes: updatedRoutes,
            finalSettings: finalSettings
          )
        }
      }
    } catch {
      logger.error(
        "Rejected refreshed endpoint for \(peerName, privacy: .public): \(error.localizedDescription)"
      )
    }
  }

  private func activateResolvedEndpoint(
    _ endpoint: HushWireEndpoint,
    peerName: String,
    runtime: HushWireCoreRuntime,
    routes: [HushWireRouteMetadata],
    finalSettings: NEPacketTunnelNetworkSettings?
  ) {
    do {
      guard try runtime.updatePeerEndpoint(peerName: peerName, endpoint: endpoint) else { return }
      routeMetadata = routes
      if let finalSettings {
        pendingEndpointRouteCleanup = PendingEndpointRouteCleanup(
          peerName: peerName,
          endpoint: endpoint,
          settings: finalSettings
        )
      }
      guard transport?.reset() == true else {
        throw ProviderFailure.error(code: 13, description: "transport 已停止。")
      }
      try runtime.initiateHandshake(peerName: peerName)
      logger.notice(
        "Peer endpoint changed after DNS refresh; peer=\(peerName, privacy: .public) endpoint=\(endpoint.displayString, privacy: .public)"
      )
    } catch {
      logger.error(
        "Could not activate refreshed endpoint for \(peerName, privacy: .public): \(error.localizedDescription)"
      )
    }
  }

  private func finishEndpointRouteTransitionIfNeeded(
    peerName: String,
    endpoint: HushWireEndpoint
  ) {
    guard
      let pending = pendingEndpointRouteCleanup,
      pending.peerName == peerName,
      pending.endpoint == endpoint
    else { return }
    pendingEndpointRouteCleanup = nil
    setTunnelNetworkSettings(pending.settings) { [weak self] error in
      if let error {
        self?.logger.error(
          "Could not remove previous endpoint route exception: \(error.localizedDescription)"
        )
      } else {
        self?.workQueue.async {
          self?.activeNetworkSettings = pending.settings
        }
        self?.logger.info("Removed previous endpoint route exception after authenticated recovery")
      }
    }
  }

  private func peerIsStale(_ peerName: String, runtime: HushWireCoreRuntime) -> Bool {
    guard
      let route = routeMetadata.first(where: { $0.peerName == peerName }),
      let transportKind = interfaceMetadata?.transport,
      let lastSeen = try? runtime.peerStatistics().first(where: { $0.peerName == peerName })?
        .lastSeenMillisecondsAgo
    else { return false }
    let timeout = endpointRecoveryTimeoutMilliseconds(route: route, transport: transportKind)
    return timeout > 0 && lastSeen >= timeout
  }

  private func endpointRecoveryTimeoutMilliseconds(
    route: HushWireRouteMetadata,
    transport: HushWireTransportKind
  ) -> UInt64 {
    switch transport {
    case .udp: UInt64(route.udpRebindAfter) * 1_000
    case .tcp: route.sessionTimeout * 1_000
    }
  }

  private func finishFailedStart(
    _ error: Error,
    completionHandler: CallbackBox<Error?>
  ) {
    let safeError = sanitizedProviderError(error)
    #if os(macOS)
      connectionError = safeError.localizedDescription
    #endif
    reportConnectionStage("failed", "启动失败：\(safeError.localizedDescription)")
    logger.error(
      "Packet Tunnel failed to start: \(safeError.localizedDescription, privacy: .public)"
    )
    tearDownRuntime()
    completionHandler.call(safeError)
  }

  private func finishFailedConfiguration(
    _ error: Error,
    completionHandler: CallbackBox<Data?>?
  ) {
    let safeError = sanitizedProviderError(error)
    #if os(macOS)
      connectionError = safeError.localizedDescription
    #endif
    reportConnectionStage("failed", "配置失败：\(safeError.localizedDescription)")
    logger.error(
      "Packet Tunnel configuration failed: \(safeError.localizedDescription, privacy: .public)"
    )
    #if os(iOS)
      UserDefaults.standard.set(
        Date().addingTimeInterval(HushWireTunnelRecoveryPolicy.retryCooldown),
        forKey: Self.retryNotBeforeKey)
    #endif
    tearDownRuntime()
    completionHandler?.call(response(ok: false, error: safeError.localizedDescription))
    cancelTunnelWithError(safeError)
  }

  private func sanitizedProviderError(_ error: Error) -> Error {
    ProviderFailure.error(
      code: (error as NSError).code,
      description: HushWireRedactor.redact(error.localizedDescription)
    )
  }

  private func tearDownRuntime() {
    runtimeGeneration = UUID()
    reasserting = false
    activatedAt = nil
    preparingConfiguration = nil
    let preparingCompletion = preparingCompletion
    self.preparingCompletion = nil
    defaultPathObservation?.invalidate()
    defaultPathObservation = nil
    pathRecoveryWorkItem?.cancel()
    pathRecoveryWorkItem = nil
    postTransitionVerifyWorkItem?.cancel()
    postTransitionVerifyWorkItem = nil
    isApplyingRecoverySettings = false
    awaitingUnderlayRecoveryAuth = false
    underlayRecoveryProbeSentAt = nil
    underlayRecoveryAttemptCount = 0
    lastPhysicalPathFingerprint = nil
    lastNetworkRecoveryAt = nil
    activeNetworkSettings = nil
    configurationDeliveryTimeout?.cancel()
    configurationDeliveryTimeout = nil
    protectedHandshakeTimeout?.cancel()
    protectedHandshakeTimeout = nil
    let pendingCompletion = pendingProtectedActivation?.completionHandler
    pendingProtectedActivation = nil
    lastPreflightAttemptAt = nil
    preflightAttemptCount = 0
    pendingWakeRecovery = false
    awaitingConfiguration = false
    running = false
    maintenanceTimer?.setEventHandler {}
    maintenanceTimer?.cancel()
    maintenanceTimer = nil
    transport?.stop()
    transport = nil
    core?.delegate = nil
    do {
      try core?.stop()
    } catch {
      logger.error("Rust Core stop failed: \(error.localizedDescription)")
    }
    core = nil
    peerNames = []
    interfaceMetadata = nil
    routeMetadata = []
    networkPolicy = .hostRoutesOnly
    activeIPv6Policy = .bypassed
    packetFamilyFilter = HushWirePacketFamilyFilter()
    lastHandshakeDescription = nil
    activeConfiguration = nil
    #if os(macOS)
      // Teardown can finish the pending callback before finishFailedConfiguration.
      // Preserve the actual failure instead of replacing it with a generic stop.
      let stoppedResponse = response(ok: false, error: connectionError ?? "隧道在认证预握手期间停止。")
    #else
      let stoppedResponse = response(ok: false, error: "隧道在认证预握手期间停止。")
    #endif
    preparingCompletion?.call(stoppedResponse)
    pendingCompletion?.call(stoppedResponse)
    let duplicateCompletions = duplicateConfigurationCompletionHandlers
    duplicateConfigurationCompletionHandlers = []
    for duplicateCompletion in duplicateCompletions {
      duplicateCompletion.call(stoppedResponse)
    }
    endpointRefreshInFlight.removeAll()
    lastEndpointRefreshAttempt.removeAll()
    pendingEndpointRouteCleanup = nil
  }
}
