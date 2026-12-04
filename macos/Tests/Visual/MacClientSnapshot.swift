import AppKit
import Combine
import NetworkExtension
import SwiftUI

// Offline-only controller fixture. This file is not included in any app target.
// The snapshot build deliberately does not compile SystemExtensionController.swift.

enum SystemExtensionInstallationState: Equatable {
  case installed, unknown, awaitingApproval
  var title: String { self == .installed ? "扩展已激活" : "等待审批" }
}
struct HushWirePeerStatus: Identifiable {
  let name = "example-peer"
  var id: String { name }
  let txBytes: UInt64 = 29_989_273
  let rxBytes: UInt64 = 153_301_811
  let endpoint: String? = "192.0.2.10:27783"
  var isStale = false
  var healthDescription: String { isStale ? "对端失联，正在恢复" : "2 秒前" }
  var trafficDescription: String { "↑ 28.6 MB  ↓ 146.2 MB" }
}
@MainActor
final class SystemExtensionController: ObservableObject {
  @Published var installationState: SystemExtensionInstallationState = .installed
  @Published var vpnStatus: NEVPNStatus = .connected
  @Published var isBusy = false
  @Published var isValidatingConfiguration = false
  @Published var profiles: [HushWireMacProfile] = []
  @Published var selectedProfileID: UUID?
  @Published var feedback = HushWireConnectionFeedback()
  @Published var ipv6Status = HushWireIPv6Status()
  @Published var isAwaitingConnectionConsent = false
  @Published var configurationValidationError: String?
  var installedExtensionBuild: String? = "27"
  var bundledExtensionBuild: String? = "27"
  var isInstalledInApplicationsFolder = true
  var launchAtLogin = false
  var extensionUpdateMessage: String?
  var extensionIsCurrent: Bool {
    installationState == .installed && installedExtensionBuild == bundledExtensionBuild
  }
  var canConnect: Bool { canEditNetworkPolicy }
  @Published var configurationSummary: HushWireConfigurationSummary? = HushWireConfigurationSummary(
    interface: "10.77.60.2/30", transport: "UDP", mtu: 1280, peerCount: 1,
    routes: ["10.77.60.1/32"], directRoutes: [],
    endpoints: ["vpn.example.com:27783"],
    resolvedEndpoints: ["192.0.2.10:27783"], routePolicy: .hostRoutesOnly, dnsServers: [])
  @Published var peerStatuses = [HushWirePeerStatus()]
  @Published var lastHandshake = "example-peer · initiator · 192.0.2.10:27783"
  @Published var providerReady = true
  @Published var draftName = "东京出口"
  @Published var selectedRoutePolicy = HushWireRoutePolicy.hostRoutesOnly
  @Published var dnsServersText = ""
  @Published var draftTOML = HushWireMacProfileStore.templateTOML()
  @Published var hasUnsavedChanges = false
  @Published var activity = "对端连接已恢复。隧道已就绪，系统 DNS 保持不变。"

  init() {
    let p1 = HushWireMacProfile(
      name: "东京出口",
      routePolicy: .splitRoutes,
      dnsServers: ["1.1.1.1"],
      endpointSummary: "vpn.example.com:27783",
      interfaceSummary: "10.77.60.2/30",
      transport: "UDP"
    )
    let p2 = HushWireMacProfile(
      name: "公司内网",
      routePolicy: .hostRoutesOnly,
      dnsServers: [],
      endpointSummary: "office.example.com:27777",
      interfaceSummary: "10.77.10.2/24",
      transport: "TCP"
    )
    let p3 = HushWireMacProfile(
      name: "新加坡全局",
      routePolicy: .fullTunnel,
      dnsServers: ["1.1.1.1", "8.8.8.8"],
      endpointSummary: "sg.example.com:27783",
      interfaceSummary: "10.77.70.2/24",
      transport: "UDP"
    )
    profiles = [p1, p2, p3]
    selectedProfileID = p1.id
  }

  var selectedProfile: HushWireMacProfile? {
    profiles.first { $0.id == selectedProfileID }
  }
  var canEditNetworkPolicy: Bool { vpnStatus == .disconnected || vpnStatus == .invalid }
  var isFullTunnelSelected: Bool { selectedRoutePolicy == .fullTunnel }
  var canConfigureDNS: Bool { selectedRoutePolicy.allowsDNS }
  var vpnStatusTitle: String {
    !providerReady
      ? "未连接" : peerStatuses.contains(where: \.isStale) ? "已连接（对端失联，正在恢复）" : "已连接（隧道就绪）"
  }
  func selectProfile(_ id: UUID, thenConnect: Bool = false) {
    selectedProfileID = id
    if let p = selectedProfile {
      draftName = p.name
      selectedRoutePolicy = p.routePolicy
      dnsServersText = p.dnsServers.joined(separator: ", ")
    }
  }
  func switchProfileAndReconnect(_ id: UUID) { selectProfile(id, thenConnect: true) }
  func updateDNSServersText(_ newValue: String) {
    dnsServersText = newValue
    hasUnsavedChanges = true
  }
  func updateDraftTOML(_ newValue: String) {
    draftTOML = newValue
    hasUnsavedChanges = true
  }
  func revertDraftChanges() { hasUnsavedChanges = false }
  func reportActivity(_ message: String) { activity = message }
  func requestSystemExtensionActivation() {}
  func importConfiguration(from url: URL) {}
  func createProfile(name: String, tomlText: String, completion: @escaping (String?) -> Void) {
    completion(nil)
  }
  func duplicateSelectedProfile() {}
  func deleteProfile(_ id: UUID) {}
  func saveVPNConfiguration(thenConnect: Bool = false, thenSwitchTo: UUID? = nil) {
    hasUnsavedChanges = false
  }
  func startTunnel() {}
  func requestConnection() {}
  func confirmConnectionConsent() {}
  func cancelConnectionConsent() { isAwaitingConnectionConsent = false }
  func stopTunnel(clearingPendingSwitch: Bool = true) {}
  func setLaunchAtLogin(_ enabled: Bool) { launchAtLogin = enabled }
  func clearConnectionLog() { feedback.clearLog() }
}

@main
struct Preview {
  @MainActor static func main() {
    let app = NSApplication.shared
    MacClientStyle.registerFonts(
      at: URL(fileURLWithPath: "macos/SystemExtension/App/Resources/Fonts"))
    NSImage(contentsOfFile: "macos/SystemExtension/App/Resources/AppIcon.icns")?.setName("AppIcon")
    app.setActivationPolicy(.regular)
    let page = MacClientPage(rawValue: CommandLine.arguments[1]) ?? .connection
    let controller = SystemExtensionController()
    if CommandLine.arguments.contains("--extension-update") {
      controller.installedExtensionBuild = "18"
      controller.extensionUpdateMessage = "检测到扩展更新；断开后将自动安装，不会打断当前连接。"
    }
    if CommandLine.arguments.contains("--ipv6-blocked")
      || CommandLine.arguments.contains("--ipv6-old-extension")
    {
      controller.selectedRoutePolicy = .fullTunnel
      controller.configurationSummary = HushWireConfigurationSummary(
        interface: "10.77.70.2/24", transport: "UDP", mtu: 1280, peerCount: 1,
        routes: ["0.0.0.0/0"], directRoutes: ["192.168.1.0/24"],
        endpoints: ["vpn.example.com:27783"], resolvedEndpoints: ["192.0.2.10:27783"],
        routePolicy: .fullTunnel, dnsServers: ["1.1.1.1"])
      controller.ipv6Status = HushWireIPv6Status(providerStatus: [
        "running": true, "ipv6PolicyActive": true,
        "ipv6Policy": CommandLine.arguments.contains("--ipv6-blocked") ? "blocked" : "bypassed",
        "ipv6DroppedPackets": 12, "ipv6DroppedBytes": 1480,
      ])
    }
    if CommandLine.arguments.contains("--failed") || CommandLine.arguments.contains("--connecting")
      || CommandLine.arguments.contains("--unconfirmed")
    {
      controller.providerReady = false
      controller.peerStatuses = []
      controller.vpnStatus = .connected
      controller.feedback.begin(now: 0)
      controller.feedback.advance(.starting)
      controller.feedback.record("macOS VPN 状态：已连接，尚未确认隧道就绪", source: "系统")
      controller.feedback.advance(.waiting)
      controller.feedback.record("已收到配置，服务器地址解析完成", source: "扩展")
      controller.feedback.advance(.authenticating)
      if CommandLine.arguments.contains("--failed") {
        controller.vpnStatus = .disconnected
        controller.feedback.fail("服务器认证握手超时（15 秒）。尚未安装隧道路由和 DNS，请检查服务器地址、端口及密钥是否匹配。")
      } else if CommandLine.arguments.contains("--unconfirmed") {
        controller.feedback.tick(now: 45)
      } else {
        controller.feedback.tick(now: 12)
      }
    }
    if CommandLine.arguments.contains("--empty") {
      controller.profiles = []
      controller.selectedProfileID = nil
      controller.configurationSummary = nil
      controller.vpnStatus = .disconnected
      controller.providerReady = false
      controller.peerStatuses = []
      controller.activity = "导入或新建一个配置即可开始连接；密钥仅保留在本地受限容器中。"
    }
    if page == .configuration {
      controller.vpnStatus = .disconnected
      controller.providerReady = false
      controller.selectedRoutePolicy = .splitRoutes
      controller.dnsServersText = "1.1.1.1"
      if !CommandLine.arguments.contains("--empty") {
        controller.configurationSummary = HushWireConfigurationSummary(
          interface: "10.77.60.2/30", transport: "UDP", mtu: 1280, peerCount: 1,
          routes: ["10.0.0.0/8", "172.16.0.0/12"], directRoutes: ["192.168.1.0/24"],
          endpoints: ["vpn.example.com:27783"], resolvedEndpoints: ["192.0.2.10:27783"],
          routePolicy: .splitRoutes, dnsServers: ["1.1.1.1"])
      }
      controller.activity = "配置已载入；可直接编辑路由策略、DNS 或 TOML 原文。"
    }
    if page == .diagnostics && !controller.peerStatuses.isEmpty {
      controller.peerStatuses[0].isStale = true
      controller.activity = "对端认证已超时，正在尝试恢复连接。"
    }
    let width = Double(CommandLine.arguments[2]) ?? 900
    let height = Double(CommandLine.arguments[3]) ?? 640
    let window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: width, height: height),
      styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered,
      defer: false)
    window.title = "HushWire · 离线界面预览"
    window.titleVisibility = .hidden
    window.titlebarAppearsTransparent = true
    window.appearance = NSAppearance(named: CommandLine.arguments[5] == "dark" ? .darkAqua : .aqua)
    window.contentView = NSHostingView(
      rootView: SystemExtensionContentView(controller: controller, selectedPage: page))
    app.finishLaunching()
    window.center()
    window.makeKeyAndOrderFront(nil)
    app.activate(ignoringOtherApps: true)
    if let target = CommandLine.arguments.first(where: { $0.hasPrefix("--click-tab=") })?.split(
      separator: "="
    ).last,
      let tab = MacClientPage(rawValue: String(target)),
      let index = MacClientPage.allCases.firstIndex(of: tab)
    {
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) {
        // Hit the empty trailing region, far to the right of the tab's label/icon.
        let point = NSPoint(x: 164, y: window.frame.height - CGFloat(116 + index * 37))
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
          let event = NSEvent.mouseEvent(
            with: type, location: point, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
            context: nil, eventNumber: 1, clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)!
          window.sendEvent(event)
        }
      }
    }
    let delay = CommandLine.arguments.contains(where: { $0.hasPrefix("--click-tab=") }) ? 1.2 : 0.7
    DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
      let capture = Process()
      capture.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
      capture.arguments = ["-x", "-o", "-l", String(window.windowNumber), CommandLine.arguments[4]]
      if (try? capture.run()) != nil {
        capture.waitUntilExit()
        if capture.terminationStatus == 0 {
          exit(0)
        }
      }
      // Fallback when screen recording permission is unavailable.
      guard let contentView = window.contentView else {
        exit(1)
      }
      contentView.layoutSubtreeIfNeeded()
      let bounds = contentView.bounds
      let scale: CGFloat = 2
      guard
        let rep = NSBitmapImageRep(
          bitmapDataPlanes: nil,
          pixelsWide: Int(bounds.width * scale),
          pixelsHigh: Int(bounds.height * scale),
          bitsPerSample: 8,
          samplesPerPixel: 4,
          hasAlpha: true,
          isPlanar: false,
          colorSpaceName: .deviceRGB,
          bytesPerRow: 0,
          bitsPerPixel: 0
        )
      else {
        exit(1)
      }
      rep.size = bounds.size
      contentView.cacheDisplay(in: bounds, to: rep)
      guard let pngData = rep.representation(using: .png, properties: [:]) else {
        exit(1)
      }
      do {
        try pngData.write(to: URL(fileURLWithPath: CommandLine.arguments[4]))
        exit(0)
      } catch {
        print("Failed to write snapshot: \(error)")
        exit(1)
      }
    }
    app.run()
  }
}
