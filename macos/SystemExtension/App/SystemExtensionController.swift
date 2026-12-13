import Combine
import Darwin
import Foundation
@preconcurrency import NetworkExtension
import ServiceManagement
import SystemExtensions

enum SystemExtensionInstallationState: Equatable {
  case unknown
  case notInstalled
  case requesting
  case awaitingApproval
  case installed
  case updateAvailable
  case restartRequired
  case uninstalling
  case failed(String)

  var title: String {
    switch self {
    case .unknown: "尚未检查"
    case .notInstalled: "未激活"
    case .requesting: "正在提交安装请求"
    case .awaitingApproval: "等待系统设置批准"
    case .installed: "扩展已激活"
    case .updateAvailable: "扩展待更新"
    case .restartRequired: "扩展更新需重启 Mac"
    case .uninstalling: "正在卸载"
    case .failed(let message): "失败：\(message)"
    }
  }
}

struct HushWirePeerStatus: Identifiable, Equatable {
  var id: String { name }
  let name: String
  let txBytes: UInt64
  let rxBytes: UInt64
  let lastSeenMillisecondsAgo: UInt64?
  let endpoint: String?
  let recoveryTimeoutMilliseconds: UInt64
  let isStale: Bool
  let endpointRefreshInFlight: Bool

  private static let byteFormatter: ByteCountFormatter = {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .binary
    return formatter
  }()

  var lastSeenDescription: String {
    guard let milliseconds = lastSeenMillisecondsAgo else { return "从未收到认证流量" }
    if milliseconds < 1_000 { return "刚刚" }
    return "\(milliseconds / 1_000) 秒前"
  }

  var trafficDescription: String {
    "↑ \(Self.byteFormatter.string(fromByteCount: Int64(clamping: txBytes)))  "
      + "↓ \(Self.byteFormatter.string(fromByteCount: Int64(clamping: rxBytes)))"
  }

  var healthDescription: String {
    if endpointRefreshInFlight { return "对端失联，正在更新 endpoint" }
    if isStale { return "对端失联，正在恢复" }
    return lastSeenDescription
  }
}

@MainActor
final class SystemExtensionController: NSObject, ObservableObject {
  @Published private(set) var installationState: SystemExtensionInstallationState = .unknown
  @Published private(set) var vpnStatus: NEVPNStatus = .invalid
  @Published private(set) var isBusy = false
  @Published private(set) var isValidatingConfiguration = false
  @Published private(set) var profiles: [HushWireMacProfile] = []
  @Published private(set) var selectedProfileID: UUID?
  @Published private(set) var configurationSummary: HushWireConfigurationSummary?
  @Published private(set) var configurationValidationError: String?
  @Published private(set) var peerStatuses: [HushWirePeerStatus] = []
  @Published private(set) var lastHandshake = ""
  @Published private(set) var providerReady = false {
    didSet { if !providerReady { ipv6Status = HushWireIPv6Status() } }
  }
  @Published private(set) var ipv6Status = HushWireIPv6Status()
  @Published var draftName = ""
  @Published private(set) var selectedRoutePolicy = HushWireRoutePolicy.hostRoutesOnly
  @Published var dnsServersText = ""
  @Published var draftTOML = ""
  @Published private(set) var feedback = HushWireConnectionFeedback()
  @Published private(set) var installedExtensionBuild: String?
  @Published var isAwaitingConnectionConsent = false
  @Published private(set) var launchAtLogin = false
  @Published private(set) var activity = "导入或新建一个配置即可开始连接；密钥仅保留在本地受限容器中。" {
    didSet { feedback.record(activity) }
  }
  let isInstalledInApplicationsFolder = HushWireAppLocationPolicy.isInstalledInApplicationsFolder()

  // Baseline for tracking unsaved changes in the active profile editor.
  @Published private(set) var savedName = ""
  @Published private(set) var savedRoutePolicy = HushWireRoutePolicy.hostRoutesOnly
  @Published private(set) var savedDNSText = ""
  @Published private(set) var savedTOML = ""

  private var manager: NETunnelProviderManager?
  private var statusObserver: NSObjectProtocol?
  private var providerPollTimer: DispatchSourceTimer?
  private var configurationDeliveryInFlight = false
  private var configurationDeliveryLeadership: FileHandle?
  private var awaitingExternalConfigurationConfirmation = false
  private var stopRequestedByThisController = false
  private var providerStatusEpoch: UInt64 = 0
  private var propertiesRequest: OSSystemExtensionRequest?
  private var activationRequest: OSSystemExtensionRequest?
  private var hasLoadedVPNState = false
  private var automaticExtensionUpdateAttempted = false
  private var pendingConnectionAfterExtensionActivation = false
  private var pendingLaunchConnect = CommandLine.arguments.contains("--connect")
  private var pendingLaunchDisconnect = CommandLine.arguments.contains("--disconnect")
  private var pendingSwitchTargetProfileID: UUID?
  private var extensionCheckTicks = 0
  private var pendingConsentFingerprint: String?
  private var inspectionGeneration = UUID()
  let bundledExtensionBuild: String? = {
    let url = Bundle.main.bundleURL.appendingPathComponent(
      "Contents/Library/SystemExtensions/\(SystemExtensionConstants.extensionBundleIdentifier).systemextension"
    )
    return Bundle(url: url)?.object(forInfoDictionaryKey: "CFBundleVersion") as? String
  }()
  private var connectionGeneration = UUID()
  private var statusRequestID: UUID?
  private var statusRequestStartedAt: TimeInterval = 0
  private static let validationWorker = HushWireBoundedOperation<HushWireConfigurationSummary>(
    label: "com.jamie.HushWire.connection-validation")
  private static let inspectionWorker = HushWireBoundedOperation<HushWireMacProfileInspection>(
    label: "com.jamie.HushWire.profile-inspection")

  override init() {
    super.init()
    statusObserver = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      Task { @MainActor in
        guard let self else { return }
        self.observeConnectionStatus()
        self.refreshProviderStatus()
      }
    }
    refreshLaunchAtLoginStatus()
    if isInstalledInApplicationsFolder {
      refreshSystemExtensionStatus()
    } else {
      installationState = .failed("请先将 HushWire.app 移入“应用程序 (/Applications)”文件夹后再打开。")
      activity = "检测到当前未从“应用程序”文件夹运行；请先移入 /Applications 后重新打开。"
    }
    bootstrapProfiles()
    loadSavedConfiguration(reportResult: false)
    let timer = DispatchSource.makeTimerSource(queue: .main)
    timer.schedule(deadline: .now() + 1, repeating: 2)
    timer.setEventHandler { [weak self] in
      guard let self else { return }
      self.feedback.tick()
      self.observeConnectionStatus()
      if self.vpnStatus == .connected || self.vpnStatus == .connecting
        || self.vpnStatus == .reasserting
      {
        self.refreshProviderStatus()
      }
      self.automaticallyUpdateExtensionIfNeeded()
      self.refreshPendingExtensionStatusIfNeeded()
      self.performPendingLaunchActionIfReady()
    }
    providerPollTimer = timer
    timer.resume()
  }

  deinit {
    if let statusObserver {
      NotificationCenter.default.removeObserver(statusObserver)
    }
    providerPollTimer?.setEventHandler {}
    providerPollTimer?.cancel()
  }

  var selectedProfile: HushWireMacProfile? {
    guard let selectedProfileID else { return nil }
    return profiles.first { $0.id == selectedProfileID }
  }

  var hasUnsavedChanges: Bool {
    guard selectedProfileID != nil else { return false }
    let normalizedDraftName = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
    let normalizedSavedName = savedName.trimmingCharacters(in: .whitespacesAndNewlines)
    let normalizedDraftDNS = HushWireNetworkPolicy.parseDNSServers(dnsServersText).joined(
      separator: ", ")
    let normalizedSavedDNS = HushWireNetworkPolicy.parseDNSServers(savedDNSText).joined(
      separator: ", ")
    return normalizedDraftName != normalizedSavedName
      || normalizedDraftDNS != normalizedSavedDNS
      || draftTOML != savedTOML
  }

  var vpnStatusTitle: String {
    switch vpnStatus {
    case .invalid: "未配置"
    case .disconnected: "未连接"
    case .connecting: "正在连接"
    case .connected:
      if !providerReady {
        "已连接（正在配置）"
      } else if peerStatuses.contains(where: \.isStale) {
        "已连接（对端失联，正在恢复）"
      } else {
        "已连接（隧道就绪）"
      }
    case .reasserting: "正在恢复"
    case .disconnecting: "正在断开"
    @unknown default: "未知状态"
    }
  }

  var canEditNetworkPolicy: Bool {
    !isBusy && !feedback.isConnecting && (vpnStatus == .invalid || vpnStatus == .disconnected)
  }

  var extensionIsCurrent: Bool {
    installationState == .installed
      && HushWireExtensionUpdatePolicy.isCurrent(
        installedBuild: installedExtensionBuild, bundledBuild: bundledExtensionBuild)
  }

  var canActivateExtensionOnConnect: Bool {
    switch installationState {
    case .unknown, .notInstalled, .updateAvailable, .failed:
      return true
    case .installed, .requesting, .awaitingApproval, .restartRequired, .uninstalling:
      return false
    }
  }

  var canConnect: Bool {
    isInstalledInApplicationsFolder && canEditNetworkPolicy
      && (extensionIsCurrent || canActivateExtensionOnConnect)
  }

  func refreshLaunchAtLoginStatus() {
    launchAtLogin = SMAppService.mainApp.status == .enabled
  }

  func setLaunchAtLogin(_ enabled: Bool) {
    do {
      if enabled {
        try SMAppService.mainApp.register()
      } else {
        try SMAppService.mainApp.unregister()
      }
      refreshLaunchAtLoginStatus()
      activity = launchAtLogin ? "已开启登录时自动启动。" : "已关闭登录时自动启动。"
    } catch {
      refreshLaunchAtLoginStatus()
      activity = "更新登录自启设置失败：\(error.localizedDescription)"
    }
  }

  var isFullTunnelSelected: Bool {
    selectedRoutePolicy == .fullTunnel
  }

  var canConfigureDNS: Bool {
    selectedRoutePolicy.allowsDNS
  }

  var extensionUpdateMessage: String? {
    switch installationState {
    case .updateAvailable:
      return canEditNetworkPolicy
        ? "检测到扩展更新，正在准备自动安装。"
        : "检测到扩展更新；断开后将自动安装，不会打断当前连接。"
    case .notInstalled: return "正在准备安装系统扩展；如 macOS 要求，请批准系统授权。"
    case .requesting: return "正在安装或更新系统扩展…"
    case .awaitingApproval: return "请在系统设置 → 通用 → 登录项与扩展中允许 HushWire，完成后会自动更新状态。"
    case .restartRequired: return "macOS 要求重新启动才能完成扩展更新；重启前不能使用新扩展连接。"
    case .failed(let detail): return "扩展检查或更新失败：\(detail)。可在诊断页重试。"
    default: return nil
    }
  }

  // MARK: - Profile Lifecycle

  private func bootstrapProfiles() {
    profiles = HushWireMacProfileStore.loadProfiles()
    if profiles.isEmpty,
      let migrated = HushWireMacProfileStore.migrateLegacyActiveConfigurationIfNeeded(
        routePolicy: selectedRoutePolicy,
        dnsServers: HushWireNetworkPolicy.parseDNSServers(dnsServersText)
      )
    {
      profiles = [migrated]
    }
    let initialID =
      HushWireMacProfileStore.selectedProfileID.flatMap { id in
        profiles.contains(where: { $0.id == id }) ? id : nil
      } ?? profiles.first?.id
    if let initialID, let profile = profiles.first(where: { $0.id == initialID }) {
      applyProfileToEditor(profile, loadConfigurationFromDisk: true)
    }
  }

  private func applyProfileToEditor(
    _ profile: HushWireMacProfile,
    loadConfigurationFromDisk: Bool
  ) {
    selectedProfileID = profile.id
    HushWireMacProfileStore.selectedProfileID = profile.id
    draftName = profile.name
    selectedRoutePolicy = profile.routePolicy
    dnsServersText = profile.dnsServers.joined(separator: ", ")
    if loadConfigurationFromDisk {
      if let data = try? HushWireMacProfileStore.loadConfiguration(for: profile.id),
        let text = String(data: data, encoding: .utf8)
      {
        if let parsedDNS = HushWireTOMLDNS.parse(from: text) {
          draftTOML = text
          dnsServersText = parsedDNS.joined(separator: ", ")
        } else if !profile.dnsServers.isEmpty {
          draftTOML = HushWireTOMLDNS.updating(text, dnsServers: profile.dnsServers)
          dnsServersText = profile.dnsServers.joined(separator: ", ")
        } else {
          draftTOML = text
        }
      } else {
        draftTOML = ""
      }
    }
    snapshotSavedBaseline()
    refreshDraftInspectionAsync(reportActivityOnFailure: false)
  }

  func updateDNSServersText(_ newValue: String) {
    dnsServersText = newValue
    let servers = HushWireNetworkPolicy.parseDNSServers(newValue)
    let updatedTOML = HushWireTOMLDNS.updating(draftTOML, dnsServers: servers)
    if updatedTOML != draftTOML {
      draftTOML = updatedTOML
    }
  }

  func updateDraftTOML(_ newValue: String) {
    draftTOML = newValue
    let parsedDNS = HushWireTOMLDNS.parse(from: newValue) ?? []
    let formattedDNS = parsedDNS.joined(separator: ", ")
    let currentNormalized = HushWireNetworkPolicy.parseDNSServers(dnsServersText).joined(
      separator: ", ")
    if formattedDNS != currentNormalized {
      dnsServersText = formattedDNS
    }
  }

  private func snapshotSavedBaseline() {
    savedName = draftName
    savedRoutePolicy = selectedRoutePolicy
    savedDNSText = dnsServersText
    savedTOML = draftTOML
  }

  func selectProfile(_ profileID: UUID, thenConnect: Bool = false) {
    guard canEditNetworkPolicy else {
      activity = "请先断开当前隧道，再切换服务器配置。"
      return
    }
    guard let profile = profiles.first(where: { $0.id == profileID }) else { return }
    if profileID == selectedProfileID {
      if thenConnect { requestConnection() }
      return
    }

    applyProfileToEditor(profile, loadConfigurationFromDisk: true)
    do {
      try HushWireMacProfileStore.syncActiveConfiguration(from: profile.id)
      syncManagerWithCurrentProfile(
        policy: try HushWireNetworkPolicy(
          routePolicy: profile.routePolicy,
          dnsServers: profile.dnsServers
        ),
        preferredEndpoint: profile.endpointSummary.isEmpty ? nil : profile.endpointSummary,
        successMessage: "已切换到配置「\(profile.name)」。",
        thenConnect: thenConnect
      )
    } catch {
      configurationValidationError = error.localizedDescription
      activity = "切换配置失败：\(error.localizedDescription)"
    }
  }

  func switchProfileAndReconnect(_ profileID: UUID) {
    guard profileID != selectedProfileID,
      let target = profiles.first(where: { $0.id == profileID })
    else { return }
    if canEditNetworkPolicy {
      selectProfile(profileID, thenConnect: true)
      return
    }
    pendingSwitchTargetProfileID = profileID
    activity = "正在断开当前连接并切换到「\(target.name)」…"
    stopTunnel(clearingPendingSwitch: false)
  }

  func revertDraftChanges() {
    guard canEditNetworkPolicy, selectedProfileID != nil else { return }
    draftName = savedName
    selectedRoutePolicy = savedRoutePolicy
    dnsServersText = savedDNSText
    draftTOML = savedTOML
    configurationValidationError = nil
    refreshDraftInspectionAsync(reportActivityOnFailure: false)
    activity = "已还原未保存的更改。"
  }

  func reportActivity(_ message: String) {
    activity = message
  }

  func importConfiguration(from url: URL) {
    guard canEditNetworkPolicy else {
      activity = "请先断开当前隧道，再导入新配置。"
      return
    }
    let accessed = url.startAccessingSecurityScopedResource()
    defer {
      if accessed { url.stopAccessingSecurityScopedResource() }
    }

    do {
      if let fileSize = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize,
        fileSize > HushWireMacProfileInspector.maximumConfigurationSize
      {
        throw HushWireCoreError.operation("配置文件超过 1 MiB，已拒绝导入。")
      }
      let data = try Data(contentsOf: url)
      try HushWireMacProfileInspector.validateSize(data)
      let proposedName = url.deletingPathExtension().lastPathComponent
      importConfigurationData(data, proposedName: proposedName)
    } catch {
      activity = "导入配置失败：\(error.localizedDescription)"
    }
  }

  func createProfile(name: String, tomlText: String, completion: @escaping (String?) -> Void) {
    guard canEditNetworkPolicy else {
      completion("请先断开当前隧道，再新建配置。")
      return
    }
    let data = Data(tomlText.utf8)
    do {
      try HushWireMacProfileInspector.validateSize(data)
    } catch {
      completion(error.localizedDescription)
      return
    }
    isBusy = true
    isValidatingConfiguration = true
    activity = "正在校验新配置…"
    let generation = UUID()
    inspectionGeneration = generation
    Self.inspectionWorker.execute(timeout: 10) {
      try HushWireMacProfileInspector.inspectWithInferredPolicy(data)
    } completion: { [weak self] result in
      Task { @MainActor in
        guard let self, self.inspectionGeneration == generation else { return }
        self.isValidatingConfiguration = false
        switch result {
        case .success(let inspection):
          do {
            let profile = try HushWireMacProfileStore.addProfile(
              name: name,
              configuration: data,
              summary: inspection.summary
            )
            try HushWireMacProfileStore.syncActiveConfiguration(from: profile.id)
            self.profiles = HushWireMacProfileStore.loadProfiles()
            self.selectedProfileID = profile.id
            self.draftName = profile.name
            self.selectedRoutePolicy = profile.routePolicy
            self.dnsServersText = profile.dnsServers.joined(separator: ", ")
            self.draftTOML = tomlText
            self.snapshotSavedBaseline()
            self.configurationSummary = inspection.summary
            self.configurationValidationError = nil
            self.syncManagerWithCurrentProfile(
              policy: try HushWireNetworkPolicy(
                routePolicy: profile.routePolicy,
                dnsServers: profile.dnsServers
              ),
              preferredEndpoint: inspection.summary.resolvedEndpoints.first,
              successMessage: "配置「\(profile.name)」已创建并同步至系统 VPN（\(profile.routePolicy.title)）。"
            )
            completion(nil)
          } catch {
            self.isBusy = false
            self.activity = "创建配置失败：\(error.localizedDescription)"
            completion(error.localizedDescription)
          }
        case .failure(let error):
          self.isBusy = false
          self.activity = "配置校验失败：\(error.localizedDescription)"
          completion(error.localizedDescription)
        }
      }
    }
  }

  private func importConfigurationData(_ data: Data, proposedName: String) {
    isBusy = true
    isValidatingConfiguration = true
    activity = "正在校验并导入「\(proposedName)」…"
    let generation = UUID()
    inspectionGeneration = generation
    Self.inspectionWorker.execute(timeout: 10) {
      try HushWireMacProfileInspector.inspectWithInferredPolicy(data)
    } completion: { [weak self] result in
      Task { @MainActor in
        guard let self, self.inspectionGeneration == generation else { return }
        self.isValidatingConfiguration = false
        switch result {
        case .success(let inspection):
          do {
            let profile = try HushWireMacProfileStore.addProfile(
              name: proposedName,
              configuration: data,
              summary: inspection.summary
            )
            try HushWireMacProfileStore.syncActiveConfiguration(from: profile.id)
            self.profiles = HushWireMacProfileStore.loadProfiles()
            self.selectedProfileID = profile.id
            self.draftName = profile.name
            self.selectedRoutePolicy = profile.routePolicy
            self.dnsServersText = profile.dnsServers.joined(separator: ", ")
            self.draftTOML = String(data: data, encoding: .utf8) ?? ""
            self.snapshotSavedBaseline()
            self.configurationSummary = inspection.summary
            self.configurationValidationError = nil
            self.syncManagerWithCurrentProfile(
              policy: try HushWireNetworkPolicy(
                routePolicy: profile.routePolicy,
                dnsServers: profile.dnsServers
              ),
              preferredEndpoint: inspection.summary.resolvedEndpoints.first,
              successMessage: "已导入「\(profile.name)」（自动匹配：\(profile.routePolicy.title)）。"
            )
          } catch {
            self.isBusy = false
            self.activity = "导入配置失败：\(error.localizedDescription)"
          }
        case .failure(let error):
          self.isBusy = false
          self.activity = "导入配置失败：\(error.localizedDescription)"
        }
      }
    }
  }

  func duplicateSelectedProfile() {
    guard canEditNetworkPolicy, let profile = selectedProfile else { return }
    do {
      let data = try HushWireMacProfileStore.loadConfiguration(for: profile.id)
      guard let summary = configurationSummary else {
        importConfigurationData(data, proposedName: "\(profile.name) 副本")
        return
      }
      let copy = try HushWireMacProfileStore.addProfile(
        name: "\(profile.name) 副本",
        configuration: data,
        summary: summary
      )
      try HushWireMacProfileStore.syncActiveConfiguration(from: copy.id)
      profiles = HushWireMacProfileStore.loadProfiles()
      applyProfileToEditor(copy, loadConfigurationFromDisk: true)
      syncManagerWithCurrentProfile(
        policy: try HushWireNetworkPolicy(
          routePolicy: copy.routePolicy, dnsServers: copy.dnsServers),
        preferredEndpoint: summary.resolvedEndpoints.first,
        successMessage: "已复制为「\(copy.name)」。"
      )
    } catch {
      activity = "复制配置失败：\(error.localizedDescription)"
    }
  }

  func deleteProfile(_ profileID: UUID) {
    guard canEditNetworkPolicy else {
      activity = "请先断开当前隧道，再删除配置。"
      return
    }
    let deletedName = profiles.first(where: { $0.id == profileID })?.name ?? "配置"
    do {
      profiles = try HushWireMacProfileStore.deleteProfile(profileID)
      if let nextID = HushWireMacProfileStore.selectedProfileID,
        let nextProfile = profiles.first(where: { $0.id == nextID })
      {
        applyProfileToEditor(nextProfile, loadConfigurationFromDisk: true)
        try HushWireMacProfileStore.syncActiveConfiguration(from: nextProfile.id)
        syncManagerWithCurrentProfile(
          policy: try HushWireNetworkPolicy(
            routePolicy: nextProfile.routePolicy,
            dnsServers: nextProfile.dnsServers
          ),
          preferredEndpoint: nextProfile.endpointSummary.isEmpty
            ? nil : nextProfile.endpointSummary,
          successMessage: "已删除「\(deletedName)」，当前激活「\(nextProfile.name)」。"
        )
      } else {
        selectedProfileID = nil
        draftName = ""
        selectedRoutePolicy = .hostRoutesOnly
        dnsServersText = ""
        draftTOML = ""
        snapshotSavedBaseline()
        configurationSummary = nil
        configurationValidationError = nil
        activity = "已删除「\(deletedName)」。请导入或新建一个配置。"
      }
    } catch {
      activity = "删除配置失败：\(error.localizedDescription)"
    }
  }

  func saveVPNConfiguration(thenConnect: Bool = false, thenSwitchTo targetProfileID: UUID? = nil) {
    guard canEditNetworkPolicy else { return }
    guard let currentProfileID = selectedProfileID,
      var profile = profiles.first(where: { $0.id == currentProfileID })
    else {
      activity = "当前没有选中的配置可保存。"
      return
    }
    let parsedDNS = HushWireNetworkPolicy.parseDNSServers(dnsServersText)
    let syncedTOML = HushWireTOMLDNS.updating(draftTOML, dnsServers: parsedDNS)
    let data = Data(syncedTOML.utf8)
    do {
      try HushWireMacProfileInspector.validateSize(data)
    } catch {
      configurationValidationError = error.localizedDescription
      activity = "无法保存配置：\(error.localizedDescription)"
      return
    }

    isBusy = true
    isValidatingConfiguration = true
    configurationValidationError = nil
    activity = "正在校验并保存配置…"
    let generation = UUID()
    inspectionGeneration = generation
    let normalizedName = HushWireMacProfileInspector.normalizedName(draftName)

    Self.inspectionWorker.execute(timeout: 10) {
      try HushWireMacProfileInspector.inspectWithInferredPolicy(data)
    } completion: { [weak self] result in
      Task { @MainActor in
        guard let self, self.inspectionGeneration == generation else { return }
        self.isValidatingConfiguration = false
        switch result {
        case .success(let inspection):
          do {
            let summary = inspection.summary
            let policy = try HushWireNetworkPolicy(
              routePolicy: inspection.inferredPolicy,
              dnsServers: summary.dnsServers
            )
            let finalTOML = HushWireTOMLDNS.updating(syncedTOML, dnsServers: summary.dnsServers)
            let finalData = Data(finalTOML.utf8)
            profile.name = normalizedName
            profile.routePolicy = policy.routePolicy
            profile.dnsServers = policy.dnsServers
            profile.endpointSummary = summary.endpoints.first ?? ""
            profile.interfaceSummary = summary.interface
            profile.transport = summary.transport
            profile.updatedAt = Date()
            try HushWireMacProfileStore.updateProfile(profile, configuration: finalData)
            try HushWireMacProfileStore.syncActiveConfiguration(from: profile.id)
            self.profiles = HushWireMacProfileStore.loadProfiles()
            self.draftName = profile.name
            self.selectedRoutePolicy = policy.routePolicy
            self.dnsServersText = policy.dnsServers.joined(separator: ", ")
            self.draftTOML = finalTOML
            self.snapshotSavedBaseline()
            self.configurationSummary = summary
            self.configurationValidationError = nil
            self.syncManagerWithCurrentProfile(
              policy: policy,
              preferredEndpoint: summary.resolvedEndpoints.first,
              successMessage: "配置「\(profile.name)」已保存（\(policy.routePolicy.title)）。",
              thenConnect: thenConnect,
              thenSwitchTo: targetProfileID
            )
          } catch {
            self.isBusy = false
            self.configurationValidationError = error.localizedDescription
            self.activity = "保存配置失败：\(error.localizedDescription)"
          }
        case .failure(let error):
          self.isBusy = false
          self.configurationValidationError = error.localizedDescription
          self.activity = "配置校验失败：\(error.localizedDescription)"
        }
      }
    }
  }

  private func refreshDraftInspectionAsync(reportActivityOnFailure: Bool) {
    let data = Data(draftTOML.utf8)
    guard !data.isEmpty else {
      configurationSummary = nil
      configurationValidationError = nil
      return
    }

    isValidatingConfiguration = true
    let generation = UUID()
    inspectionGeneration = generation
    let profileID = selectedProfileID
    Self.inspectionWorker.execute(timeout: 10) {
      try HushWireMacProfileInspector.inspectWithInferredPolicy(data)
    } completion: { [weak self] result in
      Task { @MainActor in
        guard let self, self.inspectionGeneration == generation else { return }
        self.isValidatingConfiguration = false
        switch result {
        case .success(let inspection):
          let summary = inspection.summary
          self.selectedRoutePolicy = inspection.inferredPolicy
          self.configurationSummary = summary
          self.configurationValidationError = nil
          if let profileID,
            var profile = self.profiles.first(where: { $0.id == profileID }),
            profile.endpointSummary.isEmpty || profile.interfaceSummary.isEmpty
          {
            profile.endpointSummary = summary.endpoints.first ?? ""
            profile.interfaceSummary = summary.interface
            profile.transport = summary.transport
            try? HushWireMacProfileStore.updateProfile(profile)
            self.profiles = HushWireMacProfileStore.loadProfiles()
          }
        case .failure(let error):
          self.configurationValidationError = error.localizedDescription
          if reportActivityOnFailure {
            self.activity = "配置校验失败：\(error.localizedDescription)"
          }
        }
      }
    }
  }

  // MARK: - Connection & Consent

  func requestConnection() {
    guard canConnect else { return }
    if !extensionIsCurrent {
      pendingConnectionAfterExtensionActivation = true
      requestSystemExtensionActivation()
      return
    }
    if hasUnsavedChanges {
      saveVPNConfiguration(thenConnect: true)
      return
    }
    proceedToConnectionAfterSave()
  }

  private func proceedToConnectionAfterSave(alreadySyncedManager: Bool = false) {
    guard isInstalledInApplicationsFolder && canEditNetworkPolicy && extensionIsCurrent else {
      return
    }
    do {
      let policy = try currentNetworkPolicy()
      let configuration = try HushWireConfigurationStore.load()
      if !alreadySyncedManager {
        if manager == nil {
          saveVPNConfiguration(thenConnect: true)
          return
        }
        if let manager {
          let policyMismatch = (try? Self.networkPolicy(from: manager)) != policy
          let protocolMismatch =
            (manager.protocolConfiguration as? NETunnelProviderProtocol).map {
              (try? HushWireRoutingProtection.validate($0, routePolicy: policy.routePolicy)) == nil
            } ?? true
          if policyMismatch || protocolMismatch {
            saveVPNConfiguration(thenConnect: true)
            return
          }
        }
      }
      let fingerprint = HushWireConnectionConsent.fingerprint(
        configuration: configuration, policy: policy)
      if policy.routePolicy == .fullTunnel,
        !HushWireConnectionConsent.isApproved(fingerprint)
      {
        pendingConsentFingerprint = fingerprint
        isAwaitingConnectionConsent = true
        return
      }
      startTunnel()
    } catch {
      feedback.fail("无法读取连接配置：\(error.localizedDescription)", replacingGenericFailure: true)
    }
  }

  func cancelConnectionConsent() {
    isAwaitingConnectionConsent = false
    pendingConsentFingerprint = nil
  }

  func confirmConnectionConsent() {
    let expected = pendingConsentFingerprint
    cancelConnectionConsent()
    guard isInstalledInApplicationsFolder && canEditNetworkPolicy && extensionIsCurrent else {
      return
    }
    do {
      let fingerprint = HushWireConnectionConsent.fingerprint(
        configuration: try HushWireConfigurationStore.load(), policy: try currentNetworkPolicy())
      guard fingerprint == expected else {
        throw HushWireCoreError.operation("配置已变化，请重新点击连接并确认。")
      }
      HushWireConnectionConsent.recordApproval(fingerprint)
      startTunnel()
    } catch { feedback.fail(error.localizedDescription, replacingGenericFailure: true) }
  }

  private func validateConnectionConsent(_ data: Data, policy: HushWireNetworkPolicy) throws {
    guard policy.routePolicy == .fullTunnel else { return }
    guard
      HushWireConnectionConsent.isApproved(
        HushWireConnectionConsent.fingerprint(configuration: data, policy: policy))
    else {
      throw HushWireCoreError.operation("当前配置尚未获准使用全局隧道，请重新点击连接并确认。")
    }
  }

  func clearConnectionLog() { feedback.clearLog() }

  func startTunnel() {
    guard canEditNetworkPolicy && extensionIsCurrent else { return }
    feedback.begin()
    connectionGeneration = UUID()
    let generation = connectionGeneration
    guard let manager else {
      feedback.fail("请先导入或保存配置，再发起连接。")
      return
    }
    isBusy = true
    do {
      let selectedPolicy = try currentNetworkPolicy()
      let savedPolicy = try Self.networkPolicy(from: manager)
      guard let tunnelProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol else {
        throw HushWireCoreError.operation("VPN 协议配置不可用，请重新保存配置。")
      }
      try HushWireRoutingProtection.validate(
        tunnelProtocol, routePolicy: selectedPolicy.routePolicy)
      guard savedPolicy == selectedPolicy else {
        throw HushWireCoreError.operation("网络策略或 DNS 尚未同步，请先保存配置。")
      }
      let configuration = try HushWireConfigurationStore.load()
      try validateConnectionConsent(configuration, policy: selectedPolicy)
      Self.validationWorker.execute(
        timeout: 10,
        operation: {
          try HushWireConfigurationPolicy.inspect(configuration, networkPolicy: selectedPolicy)
        }
      ) { [weak self] result in
        Task { @MainActor in
          guard let self, self.connectionGeneration == generation else { return }
          self.isBusy = false
          switch result {
          case .success(let summary):
            self.configurationSummary = summary
            self.configurationValidationError = nil
            self.submitTunnelStart(manager: manager, policy: selectedPolicy)
          case .failure(let error):
            self.feedback.fail("配置校验失败：\(error.localizedDescription)")
          }
        }
      }
    } catch {
      isBusy = false
      feedback.fail("启动请求失败：\(error.localizedDescription)")
    }
  }

  private func submitTunnelStart(manager: NETunnelProviderManager, policy: HushWireNetworkPolicy) {
    do {
      try validateConnectionConsent(HushWireConfigurationStore.load(), policy: policy)
      guard let session = manager.connection as? NETunnelProviderSession else {
        throw HushWireCoreError.operation("VPN profile 不是 Packet Tunnel session。")
      }
      providerReady = false
      configurationDeliveryInFlight = false
      awaitingExternalConfigurationConfirmation = false
      stopRequestedByThisController = false
      releaseConfigurationDeliveryLeadership()
      providerStatusEpoch &+= 1
      let startOptions: [String: NSObject]? =
        policy.routePolicy == .fullTunnel
        ? [HushWireNetworkPolicy.fullTunnelApprovalOptionKey: NSNumber(value: true)]
        : nil
      feedback.advance(.starting)
      try session.startTunnel(options: startOptions)
      activity = "扩展正在启动；连接后将通过私有消息通道传递配置。"
      observeConnectionStatus()
    } catch {
      feedback.fail("启动请求失败：\(error.localizedDescription)")
    }
  }

  func stopTunnel(clearingPendingSwitch: Bool = true) {
    pendingConnectionAfterExtensionActivation = false
    if clearingPendingSwitch {
      pendingSwitchTargetProfileID = nil
    }
    connectionGeneration = UUID()
    feedback.cancel()
    isBusy = false
    statusRequestID = nil
    guard let manager else { return }
    stopRequestedByThisController = true
    manager.connection.stopVPNTunnel()
    providerReady = false
    configurationDeliveryInFlight = false
    awaitingExternalConfigurationConfirmation = false
    providerStatusEpoch &+= 1
    activity = "已请求 macOS 停止 Packet Tunnel。"
    observeConnectionStatus()
  }

  // MARK: - System Extension Activation

  private func automaticallyUpdateExtensionIfNeeded() {
    guard isInstalledInApplicationsFolder else { return }
    let needsUpdate = installationState == .updateAvailable || installationState == .notInstalled
    guard
      HushWireExtensionUpdatePolicy.shouldAutomaticallyUpdate(
        needsUpdate: needsUpdate, vpnStateKnown: hasLoadedVPNState,
        disconnected: manager == nil || manager?.connection.status == .disconnected
          || manager?.connection.status == .invalid,
        busy: isBusy || feedback.isConnecting || activationRequest != nil,
        attempted: automaticExtensionUpdateAttempted)
    else { return }
    automaticExtensionUpdateAttempted = true
    activateBundledExtension()
  }

  private func refreshPendingExtensionStatusIfNeeded() {
    guard isInstalledInApplicationsFolder else { return }
    extensionCheckTicks += 1
    guard extensionCheckTicks % 5 == 0, activationRequest == nil,
      installationState == .awaitingApproval || installationState == .uninstalling
    else { return }
    refreshSystemExtensionStatus()
  }

  private func performPendingLaunchActionIfReady() {
    guard hasLoadedVPNState else { return }
    if pendingLaunchDisconnect {
      pendingLaunchDisconnect = false
      if vpnStatus != .disconnected && vpnStatus != .invalid {
        stopTunnel()
      }
      return
    }
    if pendingLaunchConnect, !isValidatingConfiguration, canConnect, selectedProfileID != nil {
      pendingLaunchConnect = false
      requestConnection()
    }
  }

  func requestSystemExtensionActivation() {
    guard isInstalledInApplicationsFolder else {
      activity = "请先将 HushWire.app 移入“应用程序 (/Applications)”文件夹后再打开。"
      return
    }
    guard canEditNetworkPolicy, activationRequest == nil else { return }
    guard installationState != .restartRequired else {
      activity = "请先重新启动 Mac，完成 macOS 已安排的扩展更新。"
      return
    }
    automaticExtensionUpdateAttempted = false
    refreshSystemExtensionStatus()
  }

  private func activateBundledExtension() {
    isBusy = true
    installationState = .requesting
    activity = "正在请求 macOS 激活 \(SystemExtensionConstants.extensionBundleIdentifier)…"

    let request = OSSystemExtensionRequest.activationRequest(
      forExtensionWithIdentifier: SystemExtensionConstants.extensionBundleIdentifier,
      queue: .main
    )
    request.delegate = self
    activationRequest = request
    OSSystemExtensionManager.shared.submitRequest(request)
  }

  private func refreshSystemExtensionStatus() {
    guard propertiesRequest == nil else { return }
    let request = OSSystemExtensionRequest.propertiesRequest(
      forExtensionWithIdentifier: SystemExtensionConstants.extensionBundleIdentifier,
      queue: .main
    )
    propertiesRequest = request
    request.delegate = self
    OSSystemExtensionManager.shared.submitRequest(request)
  }

  // MARK: - Provider Observation & Messaging

  private func observeConnectionStatus() {
    guard let manager else { return }
    let status = manager.connection.status
    guard status != vpnStatus else { return }
    let previous = vpnStatus
    let wasReady = providerReady
    vpnStatus = status
    feedback.record("macOS VPN 状态：\(vpnStatusTitle)", source: "系统")
    if status != .connected { providerStatusEpoch &+= 1 }
    switch status {
    case .connecting:
      if !feedback.isConnecting && feedback.phase != .unconfirmed && !stopRequestedByThisController
      {
        feedback.begin()
        feedback.advance(.starting)
      }
    case .connected:
      deliverConfigurationIfNeeded()
    case .disconnected, .invalid:
      connectionGeneration = UUID()
      configurationDeliveryInFlight = false
      statusRequestID = nil
      releaseConfigurationDeliveryLeadership()
      awaitingExternalConfigurationConfirmation = false
      providerReady = false
      peerStatuses = []
      lastHandshake = ""
      if stopRequestedByThisController {
        activity = "Packet Tunnel 已断开；系统路由与 DNS 已恢复。"
      } else if feedback.isConnecting || feedback.phase == .unconfirmed || wasReady
        || previous == .connecting || previous == .connected || previous == .reasserting
      {
        let hadSpecificFailure = feedback.failure != nil && feedback.phase == .failed
        feedback.fail(wasReady ? "连接意外断开，请查看连接日志。" : "隧道未就绪便已停止，请查看连接日志。")
        feedback.record("正在向 macOS 查询本次断开的具体原因。")
        fetchDisconnectError(replacingGenericFailure: !hadSpecificFailure)
      }
      stopRequestedByThisController = false
      if let targetProfileID = pendingSwitchTargetProfileID {
        pendingSwitchTargetProfileID = nil
        selectProfile(targetProfileID, thenConnect: true)
      }
    default: break
    }
  }

  private func fetchDisconnectError(replacingGenericFailure: Bool) {
    guard let connection = manager?.connection else { return }
    let attempt = feedback.attemptID
    let generation = connectionGeneration
    connection.fetchLastDisconnectError { [weak self] error in
      Task { @MainActor in
        guard let self, self.feedback.attemptID == attempt,
          self.connectionGeneration == generation,
          self.vpnStatus == .disconnected || self.vpnStatus == .invalid
        else { return }
        if let error {
          let nsError = error as NSError
          let detail = "\(error.localizedDescription)（\(nsError.domain) / \(nsError.code)）"
          self.feedback.record(detail, source: "系统")
          self.feedback.fail(detail, replacingGenericFailure: replacingGenericFailure)
        } else if replacingGenericFailure {
          self.feedback.fail(
            "隧道未完成连接或已意外断开，系统没有提供详细原因。请检查扩展授权、服务器可达性，并复制连接日志。",
            replacingGenericFailure: true)
        }
      }
    }
  }

  private func currentNetworkPolicy() throws -> HushWireNetworkPolicy {
    try HushWireNetworkPolicy(
      routePolicy: selectedRoutePolicy,
      dnsServers: HushWireNetworkPolicy.parseDNSServers(dnsServersText)
    )
  }

  private func refreshProviderStatus() {
    guard
      let manager,
      manager.connection.status == .connected || manager.connection.status == .reasserting,
      let session = manager.connection as? NETunnelProviderSession
    else {
      if manager?.connection.status == .disconnected {
        peerStatuses = []
        lastHandshake = ""
        providerReady = false
        configurationDeliveryInFlight = false
        awaitingExternalConfigurationConfirmation = false
        releaseConfigurationDeliveryLeadership()
      }
      return
    }
    let statusEpoch = providerStatusEpoch
    if statusRequestID != nil {
      guard ProcessInfo.processInfo.systemUptime - statusRequestStartedAt >= 5 else { return }
      statusRequestID = nil
      feedback.record("扩展状态查询暂未响应；继续等待，不将系统 Connected 视为隧道就绪。")
    }
    let requestID = UUID()
    statusRequestID = requestID
    statusRequestStartedAt = ProcessInfo.processInfo.systemUptime
    do {
      try session.sendProviderMessage(Data([0x01])) { [weak self] response in
        Task { @MainActor in
          guard let self, self.statusRequestID == requestID else { return }
          self.statusRequestID = nil
          guard self.providerStatusEpoch == statusEpoch else { return }
          guard let response else {
            self.feedback.record("扩展状态查询未返回数据；等待下一次确认。")
            return
          }
          self.applyProviderStatus(response)
        }
      }
    } catch {
      statusRequestID = nil
      feedback.record("读取扩展状态失败：\(error.localizedDescription)")
    }
  }

  private func applyProviderStatus(_ data: Data) {
    guard
      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
      feedback.record("扩展状态响应格式无效，无法确认连接结果。")
      return
    }
    if let diagnostics = object["recoveryDiagnostics"] as? [String: Any] {
      feedback.mergeProviderEvents(diagnostics)
    }
    if feedback.isConnecting {
      if let phase = object["connectionStage"] as? String,
        let next = HushWireConnectionFeedback.Phase(rawValue: phase), next.isConnecting
      {
        feedback.advance(next)
      }
    }
    let running = (object["running"] as? NSNumber)?.boolValue ?? false
    let awaitingConfiguration =
      (object["awaitingConfiguration"] as? NSNumber)?.boolValue ?? false
    let recoveredFromAnotherWindow = running && awaitingExternalConfigurationConfirmation
    let becameReady = running && !providerReady
    let hadIPv6Warning = ipv6Status.needsAttention(
      tunnelReady: providerReady, fullTunnel: isFullTunnelSelected)
    ipv6Status = HushWireIPv6Status(providerStatus: object)
    if ipv6Status.needsAttention(tunnelReady: running, fullTunnel: isFullTunnelSelected),
      !hadIPv6Warning
    {
      feedback.record("IPv6 阻断未生效或尚未确认：请在诊断页更新系统扩展，并断开重连；不能仅凭新版界面判断保护已启用。")
    }
    providerReady = running
    if running, !stopRequestedByThisController { feedback.ready() }
    if let error = object["connectionError"] as? String, !error.isEmpty,
      !stopRequestedByThisController
    {
      feedback.fail(error)
    }
    lastHandshake = object["lastHandshake"] as? String ?? ""
    let wasStale = peerStatuses.contains(where: \.isStale)
    let peerObjects = object["peers"] as? [[String: Any]] ?? []
    peerStatuses = peerObjects.compactMap { peer in
      guard let name = peer["name"] as? String else { return nil }
      return HushWirePeerStatus(
        name: name,
        txBytes: Self.uint64(peer["txBytes"]),
        rxBytes: Self.uint64(peer["rxBytes"]),
        lastSeenMillisecondsAgo: peer["lastSeenMillisecondsAgo"].map(Self.uint64),
        endpoint: peer["endpoint"] as? String,
        recoveryTimeoutMilliseconds: Self.uint64(peer["recoveryTimeoutMilliseconds"]),
        isStale: (peer["isStale"] as? NSNumber)?.boolValue ?? false,
        endpointRefreshInFlight: (peer["endpointRefreshInFlight"] as? NSNumber)?.boolValue ?? false
      )
    }
    let isStale = peerStatuses.contains(where: \.isStale)
    if recoveredFromAnotherWindow {
      awaitingExternalConfigurationConfirmation = false
      updateReadyActivity(prefix: "检测到隧道已由另一个 HushWire 窗口完成配置。")
    } else if becameReady {
      updateReadyActivity()
    } else if providerReady, isStale, !wasStale {
      activity = "隧道接口仍在，但对端认证已超时；正在重新解析 endpoint 并恢复连接。"
    } else if providerReady, !isStale, wasStale {
      updateReadyActivity(prefix: "对端连接已恢复。")
    }
    if awaitingConfiguration && !running {
      deliverConfigurationIfNeeded()
    }
  }

  private func deliverConfigurationIfNeeded() {
    guard
      vpnStatus == .connected,
      !providerReady,
      !configurationDeliveryInFlight,
      !stopRequestedByThisController,
      feedback.phase != .failed,
      let manager,
      let session = manager.connection as? NETunnelProviderSession
    else { return }

    let generation = connectionGeneration
    do {
      guard try acquireConfigurationDeliveryLeadership() else {
        awaitingExternalConfigurationConfirmation = true
        activity = "另一个 HushWire 窗口正在安装隧道配置；当前窗口等待扩展确认。"
        return
      }
      let configuration = try HushWireConfigurationStore.load()
      try validateConnectionConsent(configuration, policy: Self.networkPolicy(from: manager))
      var message = Data([0x02])
      message.append(configuration)
      configurationDeliveryInFlight = true
      feedback.advance(.waiting)
      activity = "正在通过私有 provider message 安装隧道配置…"
      try session.sendProviderMessage(message) { [weak self] response in
        Task { @MainActor in
          guard let self, self.connectionGeneration == generation,
            !self.stopRequestedByThisController,
            self.manager?.connection.status == .connected
          else { return }
          self.configurationDeliveryInFlight = false
          guard
            let response,
            let object = try? JSONSerialization.jsonObject(with: response) as? [String: Any],
            (object["ok"] as? NSNumber)?.boolValue == true
          else {
            let detail =
              response.flatMap { data in
                (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"]
                  as? String
              } ?? "扩展没有返回成功响应。"
            self.providerReady = false
            self.awaitingExternalConfigurationConfirmation = response == nil
            self.providerStatusEpoch &+= 1
            self.releaseConfigurationDeliveryLeadership()
            if response == nil {
              self.activity = "扩展配置响应未返回；正在确认是否已由另一个 HushWire 窗口完成配置。"
            } else {
              self.feedback.fail(detail)
              self.activity = "安装隧道配置失败：\(detail)。扩展将自行安全停止，当前窗口不会断开共享会话。"
            }
            self.refreshProviderStatus()
            return
          }
          self.providerStatusEpoch &+= 1
          self.providerReady = true
          self.feedback.ready()
          self.awaitingExternalConfigurationConfirmation = false
          self.updateReadyActivity()
          self.refreshProviderStatus()
        }
      }
    } catch {
      configurationDeliveryInFlight = false
      providerReady = false
      awaitingExternalConfigurationConfirmation = true
      releaseConfigurationDeliveryLeadership()
      activity = "传递隧道配置失败：\(error.localizedDescription)。正在确认扩展状态，不主动断开共享会话。"
      providerStatusEpoch &+= 1
      refreshProviderStatus()
    }
  }

  private func updateReadyActivity(prefix: String? = nil) {
    let detail: String
    if let summary = configurationSummary {
      switch summary.routePolicy {
      case .hostRoutesOnly:
        detail = "隧道已就绪：仅启用 /32 路由，默认路由与 DNS 未修改。"
      case .splitRoutes:
        detail = "自定义分流已就绪：\(summary.routes.count) 条路由；DNS：\(summary.dnsDescription)。"
      case .fullTunnel:
        detail =
          "默认隧道已就绪：\(summary.directRoutes.count) 条 IPv4 直连例外；DNS：\(summary.dnsDescription)。"
      }
    } else {
      detail = "隧道已就绪。"
    }
    activity = [prefix, detail].compactMap { $0 }.joined(separator: " ")
  }

  private func acquireConfigurationDeliveryLeadership() throws -> Bool {
    if configurationDeliveryLeadership != nil {
      return true
    }
    guard
      let containerURL = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: HushWireConfigurationStore.appGroupIdentifier
      )
    else {
      throw HushWireCoreError.operation("无法访问 HushWire App Group 配置容器。")
    }
    let lockURL = containerURL.appendingPathComponent(
      "configuration-delivery.lock",
      isDirectory: false
    )
    let descriptor = lockURL.path.withCString { path in
      Darwin.open(
        path,
        O_CREAT | O_RDWR | O_EXLOCK | O_NONBLOCK,
        S_IRUSR | S_IWUSR
      )
    }
    guard descriptor >= 0 else {
      if errno == EWOULDBLOCK || errno == EAGAIN {
        return false
      }
      throw NSError(
        domain: NSPOSIXErrorDomain,
        code: Int(errno),
        userInfo: [NSLocalizedDescriptionKey: "无法获取隧道配置投递锁。"]
      )
    }
    _ = Darwin.fchmod(descriptor, S_IRUSR | S_IWUSR)
    configurationDeliveryLeadership = FileHandle(
      fileDescriptor: descriptor,
      closeOnDealloc: true
    )
    return true
  }

  private func releaseConfigurationDeliveryLeadership() {
    guard let handle = configurationDeliveryLeadership else { return }
    try? handle.close()
    configurationDeliveryLeadership = nil
  }

  private static func uint64(_ value: Any?) -> UInt64 {
    if let number = value as? NSNumber { return number.uint64Value }
    if let value = value as? UInt64 { return value }
    return 0
  }

  // MARK: - NETunnelProviderManager Synchronization

  private func loadSavedConfiguration(reportResult: Bool) {
    NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
      Task { @MainActor in
        guard let self else { return }
        if let error {
          self.isBusy = false
          if reportResult {
            self.activity = "读取 VPN 配置失败：\(error.localizedDescription)"
          }
          return
        }

        let existing = managers?.first { manager in
          (manager.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerBundleIdentifier == SystemExtensionConstants.extensionBundleIdentifier
        }
        self.hasLoadedVPNState = true
        if let existing {
          self.manager = existing
          self.vpnStatus = existing.connection.status
          // Only restore policy from system manager if we had no profile metadata yet.
          if self.profiles.isEmpty {
            self.restoreNetworkPolicy(from: existing, reportFailure: reportResult)
            if let migrated = HushWireMacProfileStore.migrateLegacyActiveConfigurationIfNeeded(
              routePolicy: self.selectedRoutePolicy,
              dnsServers: HushWireNetworkPolicy.parseDNSServers(self.dnsServersText)
            ) {
              self.profiles = [migrated]
              self.applyProfileToEditor(migrated, loadConfigurationFromDisk: true)
            }
          }
          self.isBusy = false
          if self.vpnStatus == .connected || self.vpnStatus == .reasserting {
            self.activity = "已从 macOS 恢复现有连接；正在读取实时会话。"
            self.refreshProviderStatus()
          }
        } else {
          self.isBusy = false
        }
      }
    }
  }

  private func syncManagerWithCurrentProfile(
    policy: HushWireNetworkPolicy,
    preferredEndpoint: String?,
    successMessage: String,
    thenConnect: Bool = false,
    thenSwitchTo targetProfileID: UUID? = nil
  ) {
    isBusy = true
    NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
      Task { @MainActor in
        guard let self else { return }
        if let error {
          self.isBusy = false
          self.activity = "读取系统 VPN 配置失败：\(error.localizedDescription)"
          return
        }
        let targetManager =
          managers?.first { manager in
            (manager.protocolConfiguration as? NETunnelProviderProtocol)?
              .providerBundleIdentifier == SystemExtensionConstants.extensionBundleIdentifier
          } ?? NETunnelProviderManager()
        self.hasLoadedVPNState = true

        let tunnelProtocol = NETunnelProviderProtocol()
        tunnelProtocol.providerBundleIdentifier =
          SystemExtensionConstants.extensionBundleIdentifier
        tunnelProtocol.serverAddress = preferredEndpoint ?? SystemExtensionConstants.serverAddress
        HushWireRoutingProtection.apply(to: tunnelProtocol)
        tunnelProtocol.providerConfiguration = policy.addingProviderConfiguration(to: [
          "schemaVersion": 4,
          "configurationStorage": HushWireConfigurationStore.providerStorageKind,
        ])
        targetManager.localizedDescription = SystemExtensionConstants.profileDescription
        targetManager.protocolConfiguration = tunnelProtocol
        targetManager.isEnabled = true

        targetManager.saveToPreferences { [weak self, weak targetManager] saveError in
          Task { @MainActor in
            guard let self else { return }
            self.isBusy = false
            if let saveError {
              self.activity = "保存 VPN 配置失败：\(saveError.localizedDescription)"
              return
            }
            self.manager = targetManager
            self.vpnStatus = targetManager?.connection.status ?? .invalid
            self.activity = successMessage
            if let targetProfileID {
              self.selectProfile(targetProfileID)
            } else if thenConnect {
              self.proceedToConnectionAfterSave(alreadySyncedManager: true)
            }
          }
        }
      }
    }
  }

  private func restoreNetworkPolicy(
    from manager: NETunnelProviderManager,
    reportFailure: Bool
  ) {
    do {
      let networkPolicy = try Self.networkPolicy(from: manager)
      selectedRoutePolicy = networkPolicy.routePolicy
      dnsServersText = networkPolicy.dnsServers.joined(separator: ", ")
    } catch {
      selectedRoutePolicy = .hostRoutesOnly
      dnsServersText = ""
      if reportFailure {
        activity = "VPN 网络策略无效：\(error.localizedDescription)"
      }
    }
  }

  private static func networkPolicy(
    from manager: NETunnelProviderManager
  ) throws -> HushWireNetworkPolicy {
    guard
      let tunnelProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol,
      let providerConfiguration = tunnelProtocol.providerConfiguration
    else {
      throw HushWireCoreError.operation("VPN 配置不存在。")
    }
    return try HushWireNetworkPolicy(providerConfiguration: providerConfiguration)
  }
}

extension SystemExtensionController: OSSystemExtensionRequestDelegate {
  nonisolated func request(
    _ request: OSSystemExtensionRequest,
    actionForReplacingExtension existing: OSSystemExtensionProperties,
    withExtension replacement: OSSystemExtensionProperties
  ) -> OSSystemExtensionRequest.ReplacementAction {
    existing.bundleVersion.compare(replacement.bundleVersion, options: .numeric)
      == .orderedAscending
      ? .replace : .cancel
  }

  nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
    Task { @MainActor in
      guard request === activationRequest else { return }
      installationState = .awaitingApproval
      isBusy = false
      activity = "请在“系统设置 → 通用 → 登录项与扩展”中批准 HushWire。"
    }
  }

  nonisolated func request(
    _ request: OSSystemExtensionRequest,
    didFinishWithResult result: OSSystemExtensionRequest.Result
  ) {
    Task { @MainActor in
      guard request === activationRequest else { return }
      activationRequest = nil
      isBusy = false
      if result == .willCompleteAfterReboot {
        installationState = .restartRequired
        activity = "扩展更新已接受，macOS 要求重新启动后完成激活。"
      } else {
        installationState = .unknown
        activity = "扩展安装请求完成，正在核对实际启用的版本。"
        refreshSystemExtensionStatus()
      }
    }
  }

  nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
    let nsError = error as NSError
    let detail = "\(nsError.localizedDescription) [\(nsError.domain) \(nsError.code)]"
    Task { @MainActor in
      if request === propertiesRequest {
        propertiesRequest = nil
        installationState = .failed("状态查询失败：\(detail)")
        return
      }
      guard request === activationRequest else { return }
      activationRequest = nil
      installationState = .failed(detail)
      isBusy = false
      activity = "System Extension 激活失败：\(detail)"
    }
  }

  nonisolated func request(
    _ request: OSSystemExtensionRequest,
    foundProperties properties: [OSSystemExtensionProperties]
  ) {
    Task { @MainActor in
      guard request === propertiesRequest else { return }
      propertiesRequest = nil
      let enabled = properties.filter { $0.isEnabled && !$0.isUninstalling }
      installedExtensionBuild =
        enabled.map(\.bundleVersion).sorted {
          $0.compare($1, options: .numeric) == .orderedDescending
        }.first
      guard bundledExtensionBuild != nil else {
        installationState = .failed("应用包中缺少系统扩展版本，请重新安装完整的 HushWire.app。")
        return
      }
      if properties.contains(where: { $0.isAwaitingUserApproval }) {
        installationState = .awaitingApproval
      } else if HushWireExtensionUpdatePolicy.isCurrent(
        installedBuild: installedExtensionBuild, bundledBuild: bundledExtensionBuild)
      {
        installationState = .installed
        if pendingConnectionAfterExtensionActivation {
          pendingConnectionAfterExtensionActivation = false
          if canEditNetworkPolicy && selectedProfileID != nil {
            requestConnection()
          }
          return
        }
      } else if !enabled.isEmpty {
        installationState = .updateAvailable
      } else if properties.contains(where: { $0.isUninstalling }) {
        installationState = .uninstalling
      } else {
        installationState = .notInstalled
      }
      automaticallyUpdateExtensionIfNeeded()
    }
  }
}
