import SwiftUI

@main
struct HushWireSystemApp: App {
  init() { MacClientStyle.registerFonts() }
  @StateObject private var controller = SystemExtensionController()

  var body: some Scene {
    WindowGroup {
      SystemExtensionContentView(
        controller: controller,
        selectedPage: CommandLine.arguments.contains("--show-configuration")
          ? .configuration : .connection
      )
      .frame(minWidth: 800, minHeight: 600)
    }
    .defaultSize(width: 1020, height: 780)
    .windowStyle(.hiddenTitleBar)
    .windowResizability(.contentMinSize)
  }
}
