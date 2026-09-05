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
  func stopTunnel() {}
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
