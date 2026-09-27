import AppKit
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

enum MacClientPage: String, CaseIterable, Identifiable {
  case connection = "连接"
  case configuration = "配置"
  case diagnostics = "诊断"

  var id: String { rawValue }
  var symbol: String {
    switch self {
    case .connection: "shield.lefthalf.filled"
    case .configuration: "slider.horizontal.3"
    case .diagnostics: "waveform.path.ecg"
    }
  }
}

struct SystemExtensionContentView: View {
  @ObservedObject var controller: SystemExtensionController
  @State var selectedPage: MacClientPage = .connection
  @State private var isImportingConfiguration = false
  @State private var copiedReport = false
  @State private var copiedLog = false
  @State private var isShowingConnectionLog = true
  @State private var isShowingIncludedRoutes = true
  @State private var isShowingDirectRoutes = true

  var body: some View {
    HStack(spacing: 0) {
      VStack(alignment: .leading, spacing: 0) {
        HStack(spacing: 8) {
          if let icon = NSImage(named: "AppIcon") {
            Image(nsImage: icon)
              .resizable().interpolation(.high)
              .frame(width: 32, height: 32)
              .accessibilityHidden(true)
          }
          VStack(alignment: .leading, spacing: 5) {
            Text("HushWire").font(.custom("Inter-Regular", size: 18).weight(.semibold)).fixedSize()
            Text(appVersion).font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary)
          }
        }
        .padding(.horizontal, 20)
        .padding(.top, 32)
        .padding(.bottom, 30)

        VStack(spacing: 4) {
          ForEach(MacClientPage.allCases) { page in
            Button {
              selectedPage = page
            } label: {
              HStack(spacing: 8) {
                Image(systemName: page.symbol).font(.system(size: 18)).frame(width: 24)
                Text(page.rawValue).font(MacClientStyle.label)
              }
              .frame(maxWidth: .infinity, alignment: .leading)
              .frame(height: 40)
              .padding(.horizontal, 12)
              .foregroundStyle(
                selectedPage == page ? MacClientStyle.accent : MacClientStyle.secondary
              )
              .background(
                selectedPage == page ? MacClientStyle.accent.opacity(0.12) : .clear,
                in: RoundedRectangle(cornerRadius: 8)
              )
              .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("navigation.\(page.rawValue)")
            .accessibilityAddTraits(selectedPage == page ? .isSelected : [])
          }
        }
        .padding(.horizontal, 12)
        Spacer()
        Divider()
        HStack(spacing: 8) {
          Circle().fill(statusColor).frame(width: 8, height: 8)
            .accessibilityHidden(true)
          Text(statusTitle).font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary)
        }
        .padding(.horizontal, 24).padding(.vertical, 16)
      }
      .frame(width: 195)
      .frame(maxHeight: .infinity)
      .background(MacClientStyle.sidebar.ignoresSafeArea())
      Rectangle().fill(.primary.opacity(0.1)).frame(width: 1)
      VStack(spacing: 0) {
        if selectedPage == .configuration {
          HStack {
            Text("配置").font(.custom("Inter-Regular", size: 20).weight(.semibold))
            Spacer()
            importButton
          }
          .padding(.horizontal, 32)
          .frame(height: 64)
        }
        ScrollView {
          VStack(alignment: .leading, spacing: 16) {
            if selectedPage != .configuration { pageHeading }
            switch selectedPage {
            case .connection: connectionPage
            case .configuration: configurationPage
            case .diagnostics: diagnosticsPage
            }
          }
          .frame(maxWidth: selectedPage == .configuration ? 600 : 832, alignment: .leading)
          .padding(.horizontal, 32)
          .padding(.top, selectedPage == .configuration ? 24 : 32)
          .padding(.bottom, 32)
          .frame(
            maxWidth: .infinity, alignment: selectedPage == .configuration ? .top : .topLeading)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
      .background(MacClientStyle.canvas.ignoresSafeArea())
    }
    .ignoresSafeArea(.container, edges: .top)
    .font(MacClientStyle.body)
    .foregroundStyle(MacClientStyle.primary)
    .buttonStyle(MacClientButtonStyle())
    .tint(MacClientStyle.accent)
    .fileImporter(
      isPresented: $isImportingConfiguration,
      allowedContentTypes: [UTType(filenameExtension: "toml") ?? .plainText],
      allowsMultipleSelection: false
    ) { result in
      if case .success(let urls) = result, let url = urls.first {
        controller.importConfiguration(from: url)
      }
    }
    .alert("允许此配置使用全局隧道？", isPresented: $controller.isAwaitingConnectionConsent) {
      Button("取消", role: .cancel) { controller.cancelConnectionConsent() }
      Button("允许并连接") { controller.confirmConnectionConsent() }
    } message: {
      Text(
        "默认 IPv4 流量将通过 HushWire，IPv6 请求将被阻断。IPv4 直连例外和服务器地址保持直连；断开后恢复系统网络。DNS：\(controller.configurationSummary?.dnsDescription ?? "保持系统 DNS")。\n\n记住对此配置的授权，后续连接不再询问；配置或 DNS 变化后需要重新确认。"
      )
    }
  }

  private var pageHeading: some View {
    Text(selectedPage.rawValue).font(MacClientStyle.pageTitle)
      .frame(height: 32, alignment: .leading)
      .padding(.bottom, selectedPage == .connection ? 16 : selectedPage == .configuration ? 8 : 0)
  }

  private var importButton: some View {
    Button("导入配置…", systemImage: "square.and.arrow.down") { isImportingConfiguration = true }
      .buttonStyle(MacClientButtonStyle())
      .disabled(!controller.canEditNetworkPolicy)
      .keyboardShortcut("o")
  }

  @ViewBuilder
  private var connectionPage: some View {
    if let message = controller.extensionUpdateMessage {
      MacClientCard(inset: 16, spacing: 8) {
        Label("系统扩展", systemImage: "puzzlepiece.extension")
          .font(MacClientStyle.heading)
        Text(message).font(MacClientStyle.small)
          .fixedSize(horizontal: false, vertical: true)
        if controller.installedExtensionBuild != nil {
          Text(
            "已启用 \(controller.installedExtensionBuild ?? "—") · 随 App 提供 \(controller.bundledExtensionBuild ?? "—")"
          )
          .font(MacClientStyle.small).foregroundStyle(.secondary)
        }
      }
    }
    MacClientCard {
      HStack(alignment: .center, spacing: 16) {
        Image(systemName: statusSymbol)
          .font(.system(size: 22, weight: .medium))
          .foregroundStyle(statusColor)
          .frame(width: 40, height: 40)
          .background(statusColor.opacity(0.08), in: Circle())
          .accessibilityHidden(true)
        VStack(alignment: .leading, spacing: 2) {
          Text(statusTitle).font(MacClientStyle.heading).frame(minHeight: 22)
          Text(compactStatusDetail).font(MacClientStyle.small).foregroundStyle(
            MacClientStyle.secondary
          ).fixedSize(
            horizontal: false, vertical: true)
        }
        Spacer(minLength: 0)
        if controller.isBusy || controller.feedback.isConnecting {
          ProgressView().controlSize(.small)
            .accessibilityLabel("正在连接，\(controller.feedback.phase.title)")
        }
        connectionAction
      }
    }

    if let failure = controller.feedback.failure {
      MacClientCard(inset: 16) {
        Label(
          controller.feedback.phase == .unconfirmed ? "连接状态未确认" : "连接失败",
          systemImage: "exclamationmark.triangle.fill"
        ).font(MacClientStyle.heading).foregroundStyle(.red)
        Text(failure).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        Text("可复制下方连接日志排查；重新连接会开始一次新的尝试。")
          .font(MacClientStyle.small).foregroundStyle(.secondary)
      }
      .accessibilityIdentifier("connection.failure")
    }
    if controller.isFullTunnelSelected {
      MacClientCard(inset: 16, spacing: 8) {
        Label(
          "IPv6：\(ipv6Description)",
          systemImage: ipv6Warning ? "exclamationmark.shield" : "shield.lefthalf.filled"
        )
        .font(MacClientStyle.heading)
        .foregroundStyle(ipv6Warning ? MacClientStyle.warning : MacClientStyle.primary)
        Text(
          ipv6Warning
            ? "请在诊断页更新系统扩展，并断开重连。当前不能确认 IPv6 防绕行保护。"
            : "全局连接期间阻断 IPv6；不提供 IPv6 转发。断开后恢复系统网络。"
        )
        .font(MacClientStyle.small).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      }
      .accessibilityIdentifier("connection.ipv6Protection")
    }
    connectionLog

    if let summary = controller.configurationSummary {
      HStack(spacing: 16) {
        trafficCard(title: "累计上传", symbol: "arrow.up.right", bytes: totalBytes(\.txBytes))
        trafficCard(title: "累计下载", symbol: "arrow.down.left", bytes: totalBytes(\.rxBytes))
      }
      section("当前配置", symbol: "network") {
        LazyVGrid(columns: MacClientStyle.columns, alignment: .leading, spacing: 12) {
          MacClientField(
            title: "服务器", value: summary.endpoints.joined(separator: "\n"), monospaced: true)
          MacClientField(title: "隧道地址", value: summary.interface, monospaced: true)
          MacClientField(title: "协议", value: summary.transport, monospaced: true)
          MacClientField(title: "路由模式", value: policyTitle(summary.routePolicy))
          MacClientField(title: "MTU", value: "\(summary.mtu)", monospaced: true)
          MacClientField(
            title: "DNS", value: summary.dnsServers.isEmpty ? "系统 DNS" : summary.dnsDescription)
        }
      }
      if !controller.peerStatuses.isEmpty { peersSection }
    } else {
      section("添加你的服务器", symbol: "doc.badge.plus") {
        Text("导入 TOML 配置，查看服务器和流量范围，然后连接。")
          .foregroundStyle(.secondary)
        Button("导入配置…") { isImportingConfiguration = true }
          .disabled(!controller.canEditNetworkPolicy)
        if controller.installationState != .installed {
          Button("设置系统扩展", systemImage: "arrow.right") { selectedPage = .diagnostics }
            .buttonStyle(.link)
        }
      }
    }
    if isRecovering || controller.configurationSummary == nil { activityNotice }
  }

  private var configurationPage: some View {
    VStack(alignment: .leading, spacing: 16) {
      MacClientCard(inset: 20, radius: 12, spacing: 16) {
        HStack {
          Text("路由模式").font(MacClientStyle.heading).frame(minHeight: 22)
          Spacer()
          Text(controller.canEditNetworkPolicy ? "可编辑" : "只读")
            .font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary)
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(MacClientStyle.dataBackground, in: Capsule())
            .help("连接期间不能修改配置；断开后可编辑路由模式和 DNS。")
        }
        HStack(spacing: 2) {
          ForEach(HushWireRoutePolicy.allCases) { policy in
            Button {
              controller.selectRoutePolicy(policy)
            } label: {
              Text(configurationPolicyTitle(policy))
                .font(
                  MacClientStyle.body.weight(
                    controller.selectedRoutePolicy == policy ? .medium : .regular)
                )
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background(
                  controller.selectedRoutePolicy == policy ? MacClientStyle.card : .clear,
                  in: RoundedRectangle(cornerRadius: 6))
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(controller.selectedRoutePolicy == policy ? .isSelected : [])
          }
        }
        .padding(4)
        .background(MacClientStyle.muted.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
        .disabled(!controller.canEditNetworkPolicy)
        Text(policyDetail).font(MacClientStyle.small).foregroundStyle(MacClientStyle.muted)
      }
      section("DNS 设置", symbol: "globe") {
        VStack(alignment: .leading, spacing: 8) {
          Text(controller.canConfigureDNS ? "自定义 DNS 服务器（可选）" : "指定地址模式保持系统 DNS")
            .font(MacClientStyle.small).foregroundStyle(MacClientStyle.secondary)
            .frame(minHeight: 24, alignment: .leading)
          TextField("例如：1.1.1.1, 8.8.8.8", text: $controller.dnsServersText)
            .font(MacClientStyle.mono).textFieldStyle(.plain)
            .frame(minHeight: 18)
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(MacClientStyle.canvas, in: RoundedRectangle(cornerRadius: 6))
            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(MacClientStyle.fieldBorder) }
            .disabled(!controller.canEditNetworkPolicy || !controller.canConfigureDNS)
            .help("留空时保持系统 DNS；多个 IPv4 地址用逗号分隔。")
        }
      }
      section("连接详情", symbol: "server.rack") {
        HStack(alignment: .top, spacing: 16) {
          configurationField(
            "服务器",
            value: controller.configurationSummary?.endpoints.joined(separator: "\n") ?? "未导入配置")
          configurationField("隧道地址", value: controller.configurationSummary?.interface ?? "—")
        }
        Divider().opacity(0.5)
        routeDisclosure(
          "包含路由", routes: controller.configurationSummary?.routes,
          isExpanded: $isShowingIncludedRoutes, minimumHeight: 74)
        routeDisclosure(
          "直连例外 (Direct)", routes: controller.configurationSummary?.directRoutes,
          isExpanded: $isShowingDirectRoutes, minimumHeight: 58)
      }
      VStack(spacing: 12) {
        Button {
          controller.saveVPNConfiguration()
        } label: {
          Text("保存 VPN 配置").font(MacClientStyle.body.weight(.semibold))
            .frame(maxWidth: .infinity).padding(.vertical, 12)
            .foregroundStyle(.white)
            .background(MacClientStyle.accent, in: RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .frame(maxWidth: 384)
        .disabled(!controller.canEditNetworkPolicy || controller.configurationSummary == nil)
        .opacity(
          !controller.canEditNetworkPolicy || controller.configurationSummary == nil ? 0.4 : 1)
        Label("全局模式：IPv4 走隧道，IPv6 阻断；首次或配置变化时确认", systemImage: "info.circle")
          .font(MacClientStyle.small).foregroundStyle(MacClientStyle.muted)
      }
      .frame(maxWidth: .infinity).padding(.top, 16).padding(.bottom, 16)
      activityNotice
    }
  }

  private var diagnosticsPage: some View {
    VStack(alignment: .leading, spacing: 24) {
      HStack(spacing: 10) {
        Image(systemName: statusSymbol)
        Text(statusTitle).fontWeight(.medium)
      }
      .font(.callout)
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(12)
      .foregroundStyle(isRecovering ? MacClientStyle.warningText : statusColor)
      .background(
        isRecovering ? MacClientStyle.warningBackground : statusColor.opacity(0.09),
        in: RoundedRectangle(cornerRadius: 8)
      )
      .overlay {
        RoundedRectangle(cornerRadius: 8).strokeBorder(statusColor.opacity(0.18))
      }
      section("系统状态", symbol: "desktopcomputer") {
        LazyVGrid(columns: MacClientStyle.columns, alignment: .leading, spacing: 16) {
          MacClientField(title: "VPN 状态", value: controller.vpnStatusTitle)
          MacClientField(
            title: "服务器地址",
            value: controller.configurationSummary?.endpoints.joined(separator: "\n") ?? "未配置",
            monospaced: true)
          MacClientField(title: "系统扩展", value: controller.installationState.title)
          MacClientField(
            title: "最近握手",
            value: controller.lastHandshake.isEmpty ? "暂无握手记录" : controller.lastHandshake,
            monospaced: true)
          MacClientField(title: "最近认证流量", value: latestPeerActivity)
          MacClientField(title: "累计流量（当前会话）", value: sessionTraffic, monospaced: true)
          MacClientField(title: "IPv6 策略", value: ipv6Description)
          MacClientField(title: "IPv6 丢弃（当前会话）", value: ipv6DropDescription)
        }
      }
      section("维护", symbol: "wrench.and.screwdriver") {
        MacClientValueRow(title: "客户端版本", value: appVersion)
        Divider()
        MacClientValueRow(
          title: "已启用 / 随 App 提供的扩展版本",
          value:
            "\(controller.installedExtensionBuild ?? "—") / \(controller.bundledExtensionBuild ?? "—")"
        )
        Divider()
        MacClientValueRow(
          title: "扩展标识", value: SystemExtensionConstants.extensionBundleIdentifier, monospaced: true
        )
        Divider()
        HStack {
          if controller.installationState == .awaitingApproval {
            Text("请在系统设置中允许 HushWire 扩展。")
              .font(.caption).foregroundStyle(.secondary)
          } else if !controller.canEditNetworkPolicy {
            Text("断开后可维护系统扩展。").font(.caption).foregroundStyle(.secondary)
          }
          Spacer(minLength: 8)
          Button("检查扩展更新") {
            controller.requestSystemExtensionActivation()
          }
          .disabled(!controller.canEditNetworkPolicy)
        }
      }
      connectionLog
      activityNotice
      VStack(spacing: 8) {
        Button(
          copiedReport ? "已复制诊断信息" : "复制诊断信息",
          systemImage: copiedReport ? "checkmark" : "doc.on.doc"
        ) {
          NSPasteboard.general.clearContents()
          copiedReport = NSPasteboard.general.setString(diagnosticsReport, forType: .string)
          Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            copiedReport = false
          }
        }
        .buttonStyle(MacClientButtonStyle(kind: .outline))
        Text("不含密钥").font(.caption).foregroundStyle(.secondary)
      }
      .frame(maxWidth: .infinity)
    }
  }

  private var peersSection: some View {
    MacClientCard(inset: 16, spacing: 12) {
      Text("对端会话").font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary)
        .frame(minHeight: 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.bottom, 9)
        .overlay(alignment: .bottom) { Divider() }
      if controller.peerStatuses.isEmpty {
        Text(controller.vpnStatus == .connected ? "正在等待认证流量…" : "连接后可查看对端健康与收发流量。")
          .foregroundStyle(.secondary)
      }
      ForEach(controller.peerStatuses) { peer in
        ViewThatFits(in: .horizontal) {
          HStack(spacing: 24) {
            inlineField("名称", value: peer.name)
            inlineField("端点", value: peer.endpoint ?? "等待确认")
            inlineField("最近认证流量", value: peer.healthDescription)
          }
          VStack(alignment: .leading, spacing: 8) {
            inlineField("名称", value: peer.name)
            inlineField("端点", value: peer.endpoint ?? "等待确认")
            inlineField("最近认证流量", value: peer.healthDescription)
          }
        }
        if peer.id != controller.peerStatuses.last?.id { Divider() }
      }
    }
  }

  private var activityNotice: some View {
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: "info.circle")
      Text(HushWireConnectionFeedback.safeText(controller.activity)).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
    }
    .font(.caption).foregroundStyle(.secondary)
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private var connectionLog: some View {
    MacClientCard(inset: 16, spacing: 12) {
      DisclosureGroup(isExpanded: $isShowingConnectionLog) {
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Text("本窗口最近 150 条事件 · 已隐藏密钥")
              .font(MacClientStyle.small).foregroundStyle(.secondary)
            Spacer()
            Button(copiedLog ? "已复制" : "复制日志") {
              NSPasteboard.general.clearContents()
              copiedLog = NSPasteboard.general.setString(
                controller.feedback.logText, forType: .string)
              Task { @MainActor in
                try? await Task.sleep(for: .seconds(2))
                copiedLog = false
              }
            }.disabled(controller.feedback.entries.isEmpty)
            Button("清空显示") { controller.clearConnectionLog() }
              .disabled(controller.feedback.entries.isEmpty)
          }
          ScrollViewReader { proxy in
            ScrollView {
              LazyVStack(alignment: .leading, spacing: 6) {
                if controller.feedback.entries.isEmpty {
                  Text("点击连接后，这里将显示配置校验、扩展启动、认证与最终结果。")
                    .foregroundStyle(.secondary)
                }
                ForEach(controller.feedback.entries) { entry in
                  HStack(alignment: .top, spacing: 8) {
                    Text(entry.date, format: .dateTime.hour().minute().second())
                      .foregroundStyle(.secondary).fixedSize()
                    Text("[\(entry.source)] \(entry.message)")
                      .frame(maxWidth: .infinity, alignment: .leading)
                  }
                  .id(entry.id)
                }
              }
              .font(.system(size: 11, design: .monospaced))
              .textSelection(.enabled)
              .padding(10)
            }
            .frame(height: selectedPage == .diagnostics ? 260 : 150)
            .background(MacClientStyle.canvas, in: RoundedRectangle(cornerRadius: 8))
            .onAppear {
              if let last = controller.feedback.entries.last?.id {
                proxy.scrollTo(last, anchor: .bottom)
              }
            }
            .onChange(of: controller.feedback.entries.last?.id) { _, last in
              if let last { proxy.scrollTo(last, anchor: .bottom) }
            }
          }
        }.padding(.top, 10)
      } label: {
        HStack {
          Text("连接日志").font(MacClientStyle.heading)
          Spacer()
          if controller.feedback.isConnecting {
            Text("已等待 \(controller.feedback.elapsedSeconds) 秒")
              .font(MacClientStyle.small).foregroundStyle(.secondary)
          }
        }
      }
    }
    .accessibilityIdentifier("connection.log")
  }

  @ViewBuilder
  private var connectionAction: some View {
    if controller.feedback.isConnecting || controller.vpnStatus == .connected
      || controller.vpnStatus == .reasserting
      || controller.vpnStatus == .connecting
    {
      Button(
        controller.feedback.isConnecting || controller.vpnStatus == .connecting ? "取消连接" : "断开连接"
      ) {
        controller.stopTunnel()
      }
      .buttonStyle(MacClientButtonStyle())
    } else {
      Button(controller.vpnStatus == .disconnecting ? "正在断开…" : "连接") {
        controller.requestConnection()
      }
      .buttonStyle(MacClientButtonStyle(kind: .primary))
      .disabled(!controller.canConnect || controller.configurationSummary == nil)
    }
  }

  private func section<Content: View>(
    _ title: String, symbol: String, @ViewBuilder content: () -> Content
  ) -> some View {
    MacClientCard(
      inset: selectedPage == .diagnostics ? 24 : 20, radius: selectedPage == .connection ? 8 : 12
    ) {
      Text(title).font(MacClientStyle.heading).frame(minHeight: 22)
      content()
    }
  }

  private func routeDisclosure(
    _ title: String, routes: [String]?, isExpanded: Binding<Bool>, minimumHeight: CGFloat
  ) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      Button {
        isExpanded.wrappedValue.toggle()
      } label: {
        HStack {
          Text(title).font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary)
          Spacer()
          Image(systemName: isExpanded.wrappedValue ? "chevron.down" : "chevron.right")
            .font(.system(size: 12)).foregroundStyle(MacClientStyle.muted)
        }
        .frame(minHeight: 20).padding(.vertical, 4).contentShape(Rectangle())
      }
      .buttonStyle(.plain)
      .accessibilityValue(isExpanded.wrappedValue ? "已展开" : "已折叠")
      if isExpanded.wrappedValue {
        ScrollView {
          Text(routes.map { $0.isEmpty ? "无" : $0.joined(separator: "\n") } ?? "导入配置后显示")
            .font(.custom("JetBrainsMono-Regular", size: 16)).lineSpacing(4).textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .padding(12)
        }
        .frame(height: max(minimumHeight, min(168, CGFloat(routes?.count ?? 0) * 24 + 26)))
        .background(MacClientStyle.canvas, in: RoundedRectangle(cornerRadius: 6))
        .overlay {
          RoundedRectangle(cornerRadius: 6).strokeBorder(MacClientStyle.fieldBorder.opacity(0.5))
        }
        .help("路由来自 TOML 配置。修改后重新导入即可更新；此处只读，不展示密钥。")
      }
    }
  }

  private func trafficCard(title: String, symbol: String, bytes: UInt64) -> some View {
    MacClientCard(spacing: 0) {
      Text(controller.providerReady ? "当前会话" : "连接后显示")
        .font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary).frame(height: 14)
      Text(title).font(MacClientStyle.heading).frame(height: 22).padding(.top, 8).padding(
        .bottom, 4)
      Text(
        controller.providerReady
          ? ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .binary)
          : "—"
      )
      .font(.custom("JetBrainsMono-Regular", size: 20)).monospacedDigit()
      .foregroundStyle(MacClientStyle.accent).frame(height: 28)
    }
  }

  private func inlineField(_ title: String, value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 8) {
      Text(title).font(MacClientStyle.label).foregroundStyle(MacClientStyle.muted).fixedSize()
      Text(value).font(MacClientStyle.mono).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
    }
    .frame(minHeight: 18)
  }

  private func configurationField(_ title: String, value: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(title).font(MacClientStyle.label).foregroundStyle(MacClientStyle.secondary)
        .frame(minHeight: 24, alignment: .leading)
      Text(value).font(MacClientStyle.mono).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
        .frame(minHeight: 18, alignment: .leading)
        .padding(.horizontal, 12).padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(MacClientStyle.canvas, in: RoundedRectangle(cornerRadius: 6))
        .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(MacClientStyle.fieldBorder) }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .help("来自已导入的 TOML 配置；只读。")
  }

  private func configurationPolicyTitle(_ policy: HushWireRoutePolicy) -> String {
    switch policy {
    case .hostRoutesOnly: "指定地址"
    case .splitRoutes: "自定义分流"
    case .fullTunnel: "全局"
    }
  }

  private func policyTitle(_ policy: HushWireRoutePolicy) -> String {
    policy == .hostRoutesOnly ? "指定主机" : policy.title
  }

  private var policyDetail: String {
    switch controller.selectedRoutePolicy {
    case .hostRoutesOnly: "仅转发指定列表中的 /32 地址至隧道"
    case .splitRoutes: "按配置中的 IPv4 网段分流，服务器地址保持直连"
    case .fullTunnel: "IPv4 默认走隧道，IPv6 阻断；IPv4 直连例外与服务器地址保持直连"
    }
  }

  private var compactStatusDetail: String {
    if controller.feedback.failure != nil { return "请查看下方原因与连接日志。" }
    if controller.feedback.isConnecting { return controller.feedback.phase.title }
    if controller.vpnStatus == .connected && controller.providerReady && !isRecovering {
      return "隧道已就绪"
    }
    if controller.vpnStatus == .disconnected || controller.vpnStatus == .invalid {
      return "尚未建立隧道"
    }
    return statusDetail
  }

  private var ipv6Description: String {
    controller.ipv6Status.description(
      tunnelReady: controller.providerReady, fullTunnel: controller.isFullTunnelSelected)
  }

  private var ipv6Warning: Bool {
    controller.ipv6Status.needsAttention(
      tunnelReady: controller.providerReady, fullTunnel: controller.isFullTunnelSelected)
  }

  private var ipv6DropDescription: String {
    guard controller.providerReady, controller.ipv6Status.active else { return "—" }
    return
      "\(controller.ipv6Status.droppedPackets) 包 / \(ByteCountFormatter.string(fromByteCount: Int64(clamping: controller.ipv6Status.droppedBytes), countStyle: .binary))"
  }

  private func totalBytes(_ keyPath: KeyPath<HushWirePeerStatus, UInt64>) -> UInt64 {
    controller.peerStatuses.reduce(0) { total, peer in
      let (sum, overflow) = total.addingReportingOverflow(peer[keyPath: keyPath])
      return overflow ? UInt64.max : sum
    }
  }

  private var statusTitle: String {
    if controller.feedback.failure != nil { return controller.feedback.phase.title }
    if controller.feedback.isConnecting { return "正在连接" }
    return switch controller.vpnStatus {
    case .invalid, .disconnected: "未连接"
    case .connecting: "正在连接"
    case .connected:
      if !controller.providerReady {
        "正在配置"
      } else if controller.peerStatuses.contains(where: \.isStale) {
        "正在恢复"
      } else {
        "已连接"
      }
    case .reasserting: "正在恢复"
    case .disconnecting: "正在断开"
    @unknown default: "状态未知"
    }
  }

  private var statusDetail: String {
    switch controller.vpnStatus {
    case .invalid, .disconnected: "当前设备流量由系统网络处理。"
    case .connecting: "正在启动隧道并与服务器建立会话。"
    case .connected:
      if !controller.providerReady {
        "正在应用隧道配置。"
      } else if controller.peerStatuses.contains(where: \.isStale) {
        "对端认证已超时，正在尝试恢复连接。"
      } else {
        "隧道已就绪，按当前路由配置转发流量。"
      }
    case .reasserting: "网络路径发生变化，正在恢复连接。"
    case .disconnecting: "正在等待 macOS 完成隧道退出。"
    @unknown default: "请在诊断页查看系统状态。"
    }
  }

  private var statusColor: Color {
    if controller.feedback.failure != nil { return .red }
    if isRecovering {
      return MacClientStyle.warning
    }
    if controller.vpnStatus == .connected && controller.providerReady {
      return MacClientStyle.healthy
    }
    if controller.vpnStatus == .connecting || controller.vpnStatus == .connected {
      return MacClientStyle.accent
    }
    return .secondary
  }

  private var statusSymbol: String {
    if controller.feedback.failure != nil { return "exclamationmark.shield" }
    if isRecovering {
      return "arrow.triangle.2.circlepath"
    }
    if controller.vpnStatus == .connected && controller.providerReady {
      return "checkmark.shield.fill"
    }
    if controller.vpnStatus == .connecting || controller.vpnStatus == .disconnecting
      || controller.vpnStatus == .connected
    {
      return "clock"
    }
    return "shield"
  }

  private var isRecovering: Bool {
    controller.vpnStatus == .reasserting
      || (controller.vpnStatus == .connected && controller.providerReady
        && controller.peerStatuses.contains(where: \.isStale))
  }

  private var latestPeerActivity: String {
    guard controller.providerReady, !controller.peerStatuses.isEmpty else { return "暂无认证流量" }
    return controller.peerStatuses.map { "\($0.name) · \($0.healthDescription)" }.joined(
      separator: "\n")
  }

  private var sessionTraffic: String {
    guard controller.providerReady else { return "—" }
    let upload = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: totalBytes(\.txBytes)), countStyle: .binary)
    let download = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: totalBytes(\.rxBytes)), countStyle: .binary)
    return "↑ \(upload)  ↓ \(download)"
  }

  private var pageSubtitle: String {
    switch selectedPage {
    case .connection: "你的连接状态与网络活动。"
    case .configuration: "选择哪些流量通过隧道，哪些保持直连。"
    case .diagnostics: "查看系统状态、对端会话与最新活动。"
    }
  }

  private var appVersion: String {
    Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "开发版"
  }

  private var diagnosticsReport: String {
    HushWireRedactor.redact(
      [
        "HushWire macOS \(appVersion)",
        "VPN: \(controller.vpnStatusTitle)",
        "Extension: \(controller.installationState.title)",
        "Policy: \(controller.configurationSummary?.routePolicy.title ?? "未配置")",
        "Endpoint: \(controller.configurationSummary?.endpointDescription ?? "未配置")",
        "DNS: \(controller.configurationSummary?.dnsDescription ?? "未配置")",
        "IPv6: \(ipv6Description); dropped: \(ipv6DropDescription)",
        "Handshake: \(controller.lastHandshake)",
        controller.peerStatuses.map {
          "\($0.name): \($0.healthDescription), \($0.trafficDescription)"
        }.joined(separator: "\n"),
        "Activity: \(HushWireConnectionFeedback.safeText(controller.activity))",
        "Connection log:\n\(controller.feedback.logText)",
      ].joined(separator: "\n"))
  }
}
