import AppKit
import NetworkExtension
import SwiftUI

@main
struct HushWireSystemApp: App {
  init() { MacClientStyle.registerFonts() }
  @StateObject private var controller = SystemExtensionController()
  @State private var isPresentingKeyGenerator = false
  @Environment(\.openWindow) private var openWindow

  var body: some Scene {
    Window("HushWire", id: "main") {
      SystemExtensionContentView(
        controller: controller,
        selectedPage: CommandLine.arguments.contains("--show-configuration")
          ? .configuration : .connection,
        externalKeyGeneratorTrigger: $isPresentingKeyGenerator
      )
      .frame(minWidth: 760, minHeight: 540)
    }
    .defaultSize(width: 900, height: 640)
    .windowStyle(.hiddenTitleBar)
    .windowResizability(.contentMinSize)
    .commands {
      CommandGroup(after: .newItem) {
        Button("密钥生成器") {
          openMainWindow()
          isPresentingKeyGenerator = true
        }
        .keyboardShortcut("k", modifiers: [.command, .shift])
      }
    }

    MenuBarExtra {
      HushWireMenuBarView(
        controller: controller,
        onOpenMainWindow: openMainWindow,
        onOpenKeyGenerator: { isPresentingKeyGenerator = true }
      )
    } label: {
      Image(systemName: menuBarSymbol)
        .accessibilityLabel("HushWire \(controller.vpnStatusTitle)")
    }
    .menuBarExtraStyle(.window)
  }

  private func openMainWindow() {
    openWindow(id: "main")
    NSApplication.shared.activate(ignoringOtherApps: true)
  }

  private var menuBarSymbol: String {
    if controller.feedback.failure != nil { return "exclamationmark.shield" }
    if controller.vpnStatus == .reasserting
      || (controller.vpnStatus == .connected && controller.providerReady
        && controller.peerStatuses.contains(where: \.isStale))
    {
      return "arrow.triangle.2.circlepath.circle"
    }
    if controller.vpnStatus == .connected && controller.providerReady {
      return "checkmark.shield.fill"
    }
    if controller.feedback.isConnecting || controller.vpnStatus == .connecting
      || controller.vpnStatus == .connected
    {
      return "shield.lefthalf.filled"
    }
    return "shield"
  }
}
