import AppKit
import NetworkExtension
import SwiftUI

struct HushWireMenuBarView: View {
  @ObservedObject var controller: SystemExtensionController
  var onOpenMainWindow: () -> Void
  var onOpenKeyGenerator: () -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack(spacing: 10) {
        Image(systemName: statusSymbol)
          .font(.system(size: 18, weight: .semibold))
          .foregroundStyle(statusColor)
          .frame(width: 32, height: 32)
          .background(statusColor.opacity(0.12), in: Circle())
        VStack(alignment: .leading, spacing: 2) {
          Text(statusTitle)
            .font(.system(size: 13.5, weight: .semibold))
          Text(statusSubtitle)
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
        Spacer(minLength: 4)
        if controller.isBusy || controller.feedback.isConnecting {
          ProgressView().controlSize(.small)
        }
      }

      if !controller.isInstalledInApplicationsFolder {
        VStack(alignment: .leading, spacing: 6) {
          Label("请先移入“应用程序”文件夹", systemImage: "exclamationmark.triangle.fill")
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(MacClientStyle.warningText)
          Text("macOS 要求 VPN 驱动必须从 /Applications 运行。")
            .font(.system(size: 11))
            .foregroundStyle(MacClientStyle.warningText)
          Button("打开应用程序文件夹") {
            NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications"))
          }
          .controlSize(.small)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(MacClientStyle.warningBackground, in: RoundedRectangle(cornerRadius: 8))
      }

      actionButton

      if controller.providerReady {
        HStack(spacing: 10) {
          miniStat(
            symbol: "arrow.up.right",
            value: ByteCountFormatter.string(
              fromByteCount: Int64(clamping: totalBytes(\.txBytes)), countStyle: .binary)
          )
          miniStat(
            symbol: "arrow.down.left",
            value: ByteCountFormatter.string(
              fromByteCount: Int64(clamping: totalBytes(\.rxBytes)), countStyle: .binary)
          )
        }
      }

      Divider()

      if !controller.profiles.isEmpty {
        VStack(alignment: .leading, spacing: 4) {
          HStack {
            Text("服务器配置")
              .font(.system(size: 11, weight: .medium))
              .foregroundStyle(.secondary)
            Spacer()
            if !controller.canEditNetworkPolicy {
              Text("点击可自动切换重连")
                .font(.system(size: 10.5))
                .foregroundStyle(.tertiary)
            }
          }
          .padding(.horizontal, 2)

          ScrollView {
            VStack(spacing: 3) {
              ForEach(controller.profiles) { profile in
                let isSelected = profile.id == controller.selectedProfileID
                Button {
                  if controller.canEditNetworkPolicy {
                    controller.selectProfile(profile.id)
                  } else if !isSelected {
                    controller.switchProfileAndReconnect(profile.id)
                  }
                } label: {
                  HStack(spacing: 8) {
                    Circle()
                      .fill(isSelected ? MacClientStyle.accent : .clear)
                      .frame(width: 6, height: 6)
                    VStack(alignment: .leading, spacing: 1) {
                      Text(profile.name)
                        .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
                        .lineLimit(1)
                      if !profile.endpointSummary.isEmpty {
                        Text(profile.endpointSummary)
                          .font(.system(size: 10.5, design: .monospaced))
                          .foregroundStyle(.secondary)
                          .lineLimit(1)
                      }
                    }
                    Spacer(minLength: 4)
                    MacClientBadge(text: shortPolicyTitle(profile.routePolicy))
                  }
                  .padding(.horizontal, 8)
                  .padding(.vertical, 5)
                  .background(
                    isSelected ? MacClientStyle.accent.opacity(0.1) : .clear,
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                  )
                  .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(isSelected)
              }
            }
          }
          .frame(maxHeight: 200)
        }

        Divider()
      }

      VStack(spacing: 2) {
        menuRow("打开 HushWire 主窗口", symbol: "macwindow") {
          onOpenMainWindow()
        }
        menuRow("密钥生成器", symbol: "key") {
          onOpenMainWindow()
          onOpenKeyGenerator()
        }
        Button {
          controller.setLaunchAtLogin(!controller.launchAtLogin)
        } label: {
          HStack(spacing: 8) {
            Image(systemName: controller.launchAtLogin ? "checkmark.circle.fill" : "circle")
              .font(.system(size: 12))
              .foregroundStyle(controller.launchAtLogin ? MacClientStyle.accent : .secondary)
              .frame(width: 16)
            Text("登录时自动启动")
              .font(.system(size: 12.5))
            Spacer()
          }
          .padding(.horizontal, 8)
          .padding(.vertical, 5)
          .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        Divider().padding(.vertical, 4)
        menuRow("退出 HushWire", symbol: "power") {
          NSApplication.shared.terminate(nil)
        }
      }
    }
    .padding(14)
    .frame(width: 288)
    .onChange(of: controller.isAwaitingConnectionConsent) { _, awaiting in
      if awaiting {
        onOpenMainWindow()
      }
    }
  }

  @ViewBuilder
  private var actionButton: some View {
    if controller.feedback.isConnecting || controller.vpnStatus == .connected
      || controller.vpnStatus == .reasserting || controller.vpnStatus == .connecting
    {
      Button {
        controller.stopTunnel()
      } label: {
        Text(
          controller.feedback.isConnecting || controller.vpnStatus == .connecting
            ? "取消连接" : "断开连接"
        )
        .frame(maxWidth: .infinity)
      }
      .buttonStyle(MacClientButtonStyle(kind: .secondary))
    } else {
      Button {
        controller.requestConnection()
      } label: {
        Text(
          controller.vpnStatus == .disconnecting
            ? "正在断开…"
            : (!controller.extensionIsCurrent && controller.canConnect ? "激活并连接" : "连接")
        )
        .frame(maxWidth: .infinity)
      }
      .buttonStyle(MacClientButtonStyle(kind: .primary))
      .disabled(!controller.canConnect || controller.selectedProfileID == nil)
    }
  }

  private func miniStat(symbol: String, value: String) -> some View {
    HStack(spacing: 5) {
      Image(systemName: symbol)
        .font(.system(size: 10, weight: .semibold))
        .foregroundStyle(MacClientStyle.accent)
      Text(value)
        .font(MacClientStyle.monoSmall)
        .monospacedDigit()
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 8)
    .padding(.vertical, 5)
    .background(MacClientStyle.dataBackground, in: RoundedRectangle(cornerRadius: 6))
  }

  private func menuRow(_ title: String, symbol: String, action: @escaping () -> Void) -> some View {
    Button(action: action) {
      HStack(spacing: 8) {
        Image(systemName: symbol)
          .font(.system(size: 12))
          .foregroundStyle(.secondary)
          .frame(width: 16)
        Text(title)
          .font(.system(size: 12.5))
        Spacer()
      }
      .padding(.horizontal, 8)
      .padding(.vertical, 5)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
  }

  private func totalBytes(_ keyPath: KeyPath<HushWirePeerStatus, UInt64>) -> UInt64 {
    controller.peerStatuses.reduce(0) { total, peer in
      let (sum, overflow) = total.addingReportingOverflow(peer[keyPath: keyPath])
      return overflow ? UInt64.max : sum
    }
  }

  private func shortPolicyTitle(_ policy: HushWireRoutePolicy) -> String {
    switch policy {
    case .hostRoutesOnly: "指定"
    case .splitRoutes: "分流"
    case .fullTunnel: "全局"
    }
  }

  private var isRecovering: Bool {
    controller.vpnStatus == .reasserting
      || (controller.vpnStatus == .connected && controller.providerReady
        && controller.peerStatuses.contains(where: \.isStale))
  }

  private var statusTitle: String {
    if controller.feedback.failure != nil { return controller.feedback.phase.title }
    if controller.feedback.isConnecting { return "正在连接" }
    return switch controller.vpnStatus {
    case .invalid, .disconnected: "未连接"
    case .connecting: "正在连接"
    case .connected:
      !controller.providerReady ? "正在配置" : isRecovering ? "正在恢复" : "已连接"
    case .reasserting: "正在恢复"
    case .disconnecting: "正在断开"
    @unknown default: "未知状态"
    }
  }

  private var statusSubtitle: String {
    if let profile = controller.selectedProfile {
      return "\(profile.name) · \(shortPolicyTitle(controller.selectedRoutePolicy))"
    }
    return "尚未配置服务器"
  }

  private var statusColor: Color {
    if controller.feedback.failure != nil { return MacClientStyle.danger }
    if isRecovering { return MacClientStyle.warning }
    if controller.vpnStatus == .connected && controller.providerReady {
      return MacClientStyle.healthy
    }
    if controller.vpnStatus == .connecting || controller.vpnStatus == .connected
      || controller.feedback.isConnecting
    {
      return MacClientStyle.accent
    }
    return .secondary
  }

  private var statusSymbol: String {
    if controller.feedback.failure != nil { return "exclamationmark.shield" }
    if isRecovering { return "arrow.triangle.2.circlepath" }
    if controller.vpnStatus == .connected && controller.providerReady {
      return "checkmark.shield.fill"
    }
    return "shield"
  }
}
