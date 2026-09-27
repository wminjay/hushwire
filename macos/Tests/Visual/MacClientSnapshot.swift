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
  @Published var feedback = HushWireConnectionFeedback()
  @Published var ipv6Status = HushWireIPv6Status()
  @Published var isAwaitingConnectionConsent = false
  var installedExtensionBuild: String? = "20"
  var bundledExtensionBuild: String? = "20"
  var extensionUpdateMessage: String?
  var canConnect: Bool { canEditNetworkPolicy }
  @Published var configurationSummary: HushWireConfigurationSummary? = HushWireConfigurationSummary(
    interface: "10.77.60.2/30", transport: "UDP", mtu: 1280, peerCount: 1,
    routes: ["10.77.60.1/32"], directRoutes: [],
    endpoints: ["vpn.example.com:27783"],
    resolvedEndpoints: ["192.0.2.10:27783"], routePolicy: .hostRoutesOnly, dnsServers: [])
  @Published var peerStatuses = [HushWirePeerStatus()]
  @Published var lastHandshake = "example-peer · initiator · 192.0.2.10:27783"
  @Published var providerReady = true
  @Published var selectedRoutePolicy = HushWireRoutePolicy.hostRoutesOnly
  @Published var dnsServersText = ""
  @Published var activity = "对端连接已恢复。隧道已就绪，系统 DNS 保持不变。"
  var canEditNetworkPolicy: Bool { vpnStatus == .disconnected || vpnStatus == .invalid }
  var isFullTunnelSelected: Bool { selectedRoutePolicy == .fullTunnel }
  var canConfigureDNS: Bool { selectedRoutePolicy.allowsDNS }
  var vpnStatusTitle: String {
    !providerReady
      ? "未连接" : peerStatuses.contains(where: \.isStale) ? "已连接（对端失联，正在恢复）" : "已连接（隧道就绪）"
  }
  func selectRoutePolicy(_ policy: HushWireRoutePolicy) { selectedRoutePolicy = policy }
  func requestSystemExtensionActivation() {}
  func importConfiguration(from url: URL) {}
  func saveVPNConfiguration() {}
  func startTunnel() {}
  func requestConnection() {}
  func confirmConnectionConsent() {}
  func cancelConnectionConsent() { isAwaitingConnectionConsent = false }
  func stopTunnel() {}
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
      controller.configurationSummary = nil
      controller.vpnStatus = .disconnected
      controller.providerReady = false
      controller.peerStatuses = []
      controller.activity = "请选择网络策略并导入匹配的 TOML；密钥不会写入 VPN 系统偏好。"
    }
    if page == .configuration {
      controller.vpnStatus = .disconnected
      controller.providerReady = false
      controller.selectedRoutePolicy = .splitRoutes
      if !CommandLine.arguments.contains("--empty") {
        controller.configurationSummary = HushWireConfigurationSummary(
          interface: "10.77.60.2/30", transport: "UDP", mtu: 1280, peerCount: 1,
          routes: ["10.0.0.0/8", "172.16.0.0/12"], directRoutes: ["192.168.1.0/24"],
          endpoints: ["vpn.example.com:27783"], resolvedEndpoints: ["192.0.2.10:27783"],
          routePolicy: .splitRoutes, dnsServers: [])
      }
      controller.activity = "配置已载入；服务器和路由从 TOML 读取，不展示密钥。"
    }
    if page == .diagnostics && !controller.peerStatuses.isEmpty {
      controller.peerStatuses[0].isStale = true
      controller.activity = "对端认证已超时，正在尝试恢复连接。"
    }
    let width = Double(CommandLine.arguments[2]) ?? 1020
    let height = Double(CommandLine.arguments[3]) ?? 780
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
        let point = NSPoint(x: 174, y: window.frame.height - CGFloat(122 + index * 44))
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
          let event = NSEvent.mouseEvent(
            with: type, location: point, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
            context: nil, eventNumber: 1, clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)!
          window.sendEvent(event)
        }
      }
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
      let capture = Process()
      capture.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
      capture.arguments = ["-x", "-o", "-l", String(window.windowNumber), CommandLine.arguments[4]]
      try! capture.run()
      capture.waitUntilExit()
      print("Screenshot status: \(capture.terminationStatus)")
      exit(capture.terminationStatus)
    }
    app.run()
  }
}
