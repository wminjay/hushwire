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
  var externalKeyGeneratorTrigger: Binding<Bool> = .constant(false)

  @State private var isImportingConfiguration = false
  @State private var isShowingKeyGenerator = false
  @State private var isShowingNewProfileSheet = false
  @State private var newProfileSeedName = "新服务器"
  @State private var newProfileSeedTOML = HushWireMacProfileStore.templateTOML()
  @State private var isDropTargeted = false
  @State private var copiedReport = false
  @State private var copiedLog = false
  @State private var isShowingConnectionLog = false
  @State private var pendingDeleteProfile: HushWireMacProfile?
  @State private var pendingSwitchProfileID: UUID?

  var body: some View {
    HStack(spacing: 0) {
      sidebar
      Rectangle().fill(MacClientStyle.subtleBorder).frame(width: 1)
      mainContent
    }
    .ignoresSafeArea(.container, edges: .top)
    .font(MacClientStyle.body)
    .foregroundStyle(MacClientStyle.primary)
    .buttonStyle(MacClientButtonStyle())
    .tint(MacClientStyle.accent)
    .overlay {
      if isDropTargeted {
        dropOverlay
      }
    }
    .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
      handleDroppedFiles(providers)
    }
    .fileImporter(
      isPresented: $isImportingConfiguration,
      allowedContentTypes: [UTType(filenameExtension: "toml"), .plainText].compactMap { $0 },
      allowsMultipleSelection: false
    ) { result in
      if case .success(let urls) = result, let url = urls.first {
        controller.importConfiguration(from: url)
      }
    }
    .sheet(isPresented: $isShowingKeyGenerator) {
      HushWireKeyGeneratorSheet { keyPair in
        newProfileSeedName = "新服务器"
        newProfileSeedTOML = HushWireMacProfileStore.templateTOML(
          privateKey: keyPair.privateKey,
          psk: keyPair.psk
        )
        selectedPage = .configuration
        isShowingNewProfileSheet = true
      }
    }
    .sheet(isPresented: $isShowingNewProfileSheet) {
      NewProfileSheet(
        controller: controller,
        initialName: newProfileSeedName,
        initialTOML: newProfileSeedTOML
      )
    }
    .onChange(of: externalKeyGeneratorTrigger.wrappedValue) { _, shouldOpen in
      if shouldOpen {
        isShowingKeyGenerator = true
        externalKeyGeneratorTrigger.wrappedValue = false
      }
    }
    .onAppear {
      if controller.feedback.isConnecting || controller.feedback.failure != nil {
        isShowingConnectionLog = true
      }
    }
    .onChange(of: controller.feedback.isConnecting) { _, connecting in
      if connecting { isShowingConnectionLog = true }
    }
    .onChange(of: controller.feedback.failure) { _, failure in
      if failure != nil { isShowingConnectionLog = true }
    }
    .alert("允许此配置使用全局隧道？", isPresented: $controller.isAwaitingConnectionConsent) {
      Button("取消", role: .cancel) { controller.cancelConnectionConsent() }
      Button("允许并连接") { controller.confirmConnectionConsent() }
    } message: {
      Text(
        controller.configurationSummary?.ipv6Policy == .tunneled
          ? "默认 IPv4 与 IPv6 流量都将通过 HushWire 加密隧道转发。直连例外和服务器地址保持直连；断开后恢复系统网络。DNS：\(controller.configurationSummary?.dnsDescription ?? "保持系统 DNS")。\n\n记住对此配置的授权，后续连接不再询问；配置或 DNS 变化后需要重新确认。"
          : "默认 IPv4 流量将通过 HushWire，IPv6 请求将被阻断。IPv4 直连例外和服务器地址保持直连；断开后恢复系统网络。DNS：\(controller.configurationSummary?.dnsDescription ?? "保持系统 DNS")。\n\n记住对此配置的授权，后续连接不再询问；配置或 DNS 变化后需要重新确认。"
      )
    }
    .confirmationDialog(
      "删除配置「\(pendingDeleteProfile?.name ?? "")」？",
      isPresented: Binding(
        get: { pendingDeleteProfile != nil },
        set: { if !$0 { pendingDeleteProfile = nil } }
      ),
      titleVisibility: .visible
    ) {
      Button("删除配置", role: .destructive) {
        if let profile = pendingDeleteProfile {
          controller.deleteProfile(profile.id)
        }
        pendingDeleteProfile = nil
      }
      Button("取消", role: .cancel) { pendingDeleteProfile = nil }
    } message: {
      Text("将从本机移除该配置文件与策略设置，此操作不可撤销。")
    }
    .confirmationDialog(
      "当前配置有未保存的更改",
      isPresented: Binding(
        get: { pendingSwitchProfileID != nil },
        set: { if !$0 { pendingSwitchProfileID = nil } }
      ),
      titleVisibility: .visible
    ) {
      Button("保存并切换") {
        if let targetID = pendingSwitchProfileID {
          pendingSwitchProfileID = nil
          controller.saveVPNConfiguration(thenConnect: false, thenSwitchTo: targetID)
        }
      }
      Button("放弃修改并切换", role: .destructive) {
        if let targetID = pendingSwitchProfileID {
          pendingSwitchProfileID = nil
          controller.revertDraftChanges()
          controller.selectProfile(targetID)
        }
      }
      Button("取消", role: .cancel) { pendingSwitchProfileID = nil }
    } message: {
      Text("切换到其他服务器配置前，是否保存当前对路由、DNS 或 TOML 的修改？")
    }
  }

  // MARK: - Sidebar

  private var sidebar: some View {
    VStack(alignment: .leading, spacing: 0) {
      HStack(spacing: 9) {
        if let icon = NSImage(named: "AppIcon") {
          Image(nsImage: icon)
            .resizable().interpolation(.high)
            .frame(width: 28, height: 28)
            .accessibilityHidden(true)
        }
        VStack(alignment: .leading, spacing: 2) {
          Text("HushWire")
            .font(.custom("Inter-Regular", size: 15).weight(.semibold))
            .fixedSize()
          Text(appVersion)
            .font(.system(size: 10.5))
            .foregroundStyle(MacClientStyle.muted)
        }
      }
      .padding(.horizontal, 16)
      .padding(.top, 44)
      .padding(.bottom, 22)

      VStack(spacing: 3) {
        ForEach(MacClientPage.allCases) { page in
          Button {
            selectedPage = page
          } label: {
            HStack(spacing: 9) {
              Image(systemName: page.symbol)
                .font(.system(size: 14, weight: .medium))
                .frame(width: 20)
              Text(page.rawValue)
                .font(.system(size: 13, weight: selectedPage == page ? .semibold : .regular))
              Spacer(minLength: 0)
              if page == .configuration && controller.hasUnsavedChanges {
                Circle()
                  .fill(MacClientStyle.warning)
                  .frame(width: 6, height: 6)
              }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(height: 34)
            .padding(.horizontal, 10)
            .foregroundStyle(
              selectedPage == page ? MacClientStyle.accent : MacClientStyle.secondary
            )
            .background(
              selectedPage == page ? MacClientStyle.accent.opacity(0.12) : .clear,
              in: RoundedRectangle(cornerRadius: 7, style: .continuous)
            )
            .contentShape(Rectangle())
          }
          .buttonStyle(.plain)
          .accessibilityIdentifier("navigation.\(page.rawValue)")
          .accessibilityAddTraits(selectedPage == page ? .isSelected : [])
        }
      }
      .padding(.horizontal, 10)

      Spacer()

      VStack(spacing: 8) {
        Button {
          isShowingKeyGenerator = true
        } label: {
          HStack(spacing: 8) {
            Image(systemName: "key")
              .font(.system(size: 12.5))
              .frame(width: 18)
            Text("密钥生成器")
              .font(.system(size: 12))
            Spacer()
          }
          .padding(.horizontal, 10)
          .padding(.vertical, 6)
          .foregroundStyle(MacClientStyle.secondary)
          .background(MacClientStyle.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 7))
          .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 10)

        Divider().opacity(0.6)

        HStack(spacing: 7) {
          Circle().fill(statusColor).frame(width: 7, height: 7)
            .accessibilityHidden(true)
          Text(statusTitle)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(MacClientStyle.secondary)
            .lineLimit(1)
          Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.bottom, 14)
        .padding(.top, 4)
      }
    }
    .frame(width: 184)
    .frame(maxHeight: .infinity)
    .background {
      MacClientVisualEffectBackground(material: .sidebar, blendingMode: .behindWindow)
        .ignoresSafeArea()
    }
  }

  // MARK: - Main Content Switch

  @ViewBuilder
  private var mainContent: some View {
    if selectedPage == .configuration {
      configurationSplitPage
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(MacClientStyle.canvas.ignoresSafeArea())
    } else {
      VStack(spacing: 0) {
        HStack(alignment: .center, spacing: 12) {
          Text(selectedPage.rawValue).font(MacClientStyle.pageTitle)
          Spacer()
          if selectedPage == .connection {
            Button("导入配置", systemImage: "square.and.arrow.down") {
              isImportingConfiguration = true
            }
            .disabled(!controller.canEditNetworkPolicy)
            .keyboardShortcut("o")
          }
        }
        .padding(.horizontal, 24)
        .frame(height: 54)

        Divider().opacity(0.6)

        ScrollView {
          VStack(alignment: .leading, spacing: 14) {
            switch selectedPage {
            case .connection: connectionPage
            case .diagnostics: diagnosticsPage
            case .configuration: EmptyView()
            }
          }
          .frame(maxWidth: 780, alignment: .leading)
          .padding(.horizontal, 24)
          .padding(.vertical, 20)
          .frame(maxWidth: .infinity, alignment: .topLeading)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
      .background(MacClientStyle.canvas.ignoresSafeArea())
    }
  }

  // MARK: - Connection Page

  @ViewBuilder
  private var connectionPage: some View {
    if !controller.isInstalledInApplicationsFolder {
      MacClientCard(inset: 14, spacing: 8) {
        HStack(spacing: 8) {
          Image(systemName: "folder.badge.questionmark")
            .foregroundStyle(MacClientStyle.warning)
          Text("请先将 HushWire 移入“应用程序”文件夹")
            .font(MacClientStyle.heading)
            .foregroundStyle(MacClientStyle.warningText)
          Spacer()
          Button("打开应用程序文件夹") {
            NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications"))
          }
          .controlSize(.small)
        }
        Text("macOS 要求包含系统网络扩展（VPN 驱动）的应用必须从 /Applications 运行，请先退出当前应用并将 HushWire.app 拖入「应用程序」后再打开。")
          .font(MacClientStyle.small)
          .foregroundStyle(MacClientStyle.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }

    if let message = controller.extensionUpdateMessage {
      MacClientCard(inset: 14, spacing: 6) {
        HStack(spacing: 8) {
          Image(systemName: "puzzlepiece.extension.fill")
            .foregroundStyle(MacClientStyle.warning)
          Text("系统扩展").font(MacClientStyle.heading)
          Spacer()
          if controller.installedExtensionBuild != nil {
            Text(
              "已启用 \(controller.installedExtensionBuild ?? "—") · 随 App \(controller.bundledExtensionBuild ?? "—")"
            )
            .font(.system(size: 11)).foregroundStyle(MacClientStyle.muted)
          }
        }
        Text(message).font(MacClientStyle.small)
          .foregroundStyle(MacClientStyle.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }

    // Hero connection card
    MacClientCard(inset: 18, radius: 12, spacing: 14) {
      HStack(alignment: .center, spacing: 14) {
        Image(systemName: statusSymbol)
          .font(.system(size: 22, weight: .semibold))
          .foregroundStyle(statusColor)
          .frame(width: 44, height: 44)
          .background(statusColor.opacity(0.11), in: Circle())
          .accessibilityHidden(true)

        VStack(alignment: .leading, spacing: 3) {
          HStack(spacing: 8) {
            Text(statusTitle)
              .font(.custom("Inter-Regular", size: 17).weight(.semibold))
            if controller.selectedProfile != nil {
              MacClientBadge(
                text: configurationPolicyTitle(controller.selectedRoutePolicy),
                color: controller.isFullTunnelSelected
                  ? MacClientStyle.accent : MacClientStyle.secondary
              )
            }
          }
          Text(compactStatusDetail)
            .font(MacClientStyle.small)
            .foregroundStyle(MacClientStyle.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 8)

        if controller.isBusy || controller.feedback.isConnecting {
          ProgressView().controlSize(.small)
            .accessibilityLabel("正在连接，\(controller.feedback.phase.title)")
        }
        connectionAction
      }

      if !controller.profiles.isEmpty {
        Divider().opacity(0.6)
        HStack(spacing: 10) {
          Text("当前配置")
            .font(MacClientStyle.label)
            .foregroundStyle(MacClientStyle.muted)
          if controller.profiles.count > 1 {
            Menu {
              ForEach(controller.profiles) { profile in
                Button {
                  requestProfileSelection(profile.id, reconnectIfConnected: true)
                } label: {
                  HStack {
                    Text(profile.name)
                    if profile.id == controller.selectedProfileID {
                      Image(systemName: "checkmark")
                    }
                  }
                }
              }
            } label: {
              HStack(spacing: 6) {
                Text(controller.selectedProfile?.name ?? "选择配置")
                  .font(.system(size: 12.5, weight: .medium))
                Image(systemName: "chevron.up.chevron.down")
                  .font(.system(size: 10))
                  .foregroundStyle(MacClientStyle.muted)
              }
              .padding(.horizontal, 10)
              .padding(.vertical, 4)
              .background(MacClientStyle.dataBackground, in: RoundedRectangle(cornerRadius: 6))
              .overlay {
                RoundedRectangle(cornerRadius: 6)
                  .strokeBorder(MacClientStyle.fieldBorder.opacity(0.7))
              }
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
          } else {
            Text(controller.selectedProfile?.name ?? "默认配置")
              .font(.system(size: 12.5, weight: .medium))
          }

          if controller.hasUnsavedChanges {
            MacClientBadge(
              text: "有未保存更改",
              color: MacClientStyle.warningText,
              background: MacClientStyle.warningBackground
            )
          }

          Spacer()

          Button {
            selectedPage = .configuration
          } label: {
            Label("编辑配置", systemImage: "pencil")
              .font(.system(size: 11.5))
          }
          .buttonStyle(.plain)
          .foregroundStyle(MacClientStyle.accent)
        }
      }
    }

    if let failure = controller.feedback.failure {
      MacClientCard(inset: 14, spacing: 8) {
        HStack(spacing: 8) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(MacClientStyle.danger)
          Text(controller.feedback.phase == .unconfirmed ? "连接状态未确认" : "连接失败")
            .font(MacClientStyle.heading)
            .foregroundStyle(MacClientStyle.danger)
        }
        Text(failure)
          .font(MacClientStyle.small)
          .textSelection(.enabled)
          .fixedSize(horizontal: false, vertical: true)
        Text("可展开下方连接日志排查；重新连接会开始一次新的尝试。")
          .font(.system(size: 11.5)).foregroundStyle(MacClientStyle.muted)
      }
      .accessibilityIdentifier("connection.failure")
    }

    if (controller.isFullTunnelSelected || controller.configurationSummary?.ipv6Policy == .tunneled)
      && controller.selectedProfile != nil
    {
      MacClientCard(inset: 14, spacing: 6) {
        HStack(spacing: 8) {
          Image(systemName: ipv6Warning ? "exclamationmark.shield.fill" : "shield.lefthalf.filled")
            .foregroundStyle(ipv6Warning ? MacClientStyle.warning : MacClientStyle.accent)
          Text("IPv6：\(ipv6Description)")
            .font(MacClientStyle.heading)
            .foregroundStyle(ipv6Warning ? MacClientStyle.warningText : MacClientStyle.primary)
          Spacer()
          if controller.providerReady && controller.ipv6Status.active
            && controller.ipv6Status.policy == .blocked
          {
            Text(ipv6DropDescription)
              .font(MacClientStyle.monoSmall)
              .foregroundStyle(MacClientStyle.muted)
          }
        }
        Text(
          ipv6Warning
            ? "请在诊断页更新系统扩展，并断开重连。当前不能确认 IPv6 保护状态。"
            : (controller.configurationSummary?.ipv6Policy == .tunneled
              ? "已启用双栈隧道，IPv6 流量与 IPv4 一同加密转发；断开后自动恢复系统网络。"
              : "全局连接期间阻断 IPv6（不转发），断开后自动恢复系统网络；如需 IPv6 走隧道，可在配置中设置 address_v6 与 ::/0。")
        )
        .font(MacClientStyle.small).foregroundStyle(MacClientStyle.secondary)
        .fixedSize(horizontal: false, vertical: true)
      }
      .accessibilityIdentifier("connection.ipv6Protection")
    }

    if let summary = controller.configurationSummary {
      HStack(spacing: 12) {
        trafficCard(title: "累计上传", symbol: "arrow.up.right", bytes: totalBytes(\.txBytes))
        trafficCard(title: "累计下载", symbol: "arrow.down.left", bytes: totalBytes(\.rxBytes))
      }

      MacClientCard(inset: 16, spacing: 12) {
        HStack {
          Text("节点与路由摘要").font(MacClientStyle.heading)
          Spacer()
          Text("\(summary.transport) · MTU \(String(summary.mtu))")
            .font(MacClientStyle.monoSmall)
            .foregroundStyle(MacClientStyle.muted)
        }
        LazyVGrid(columns: MacClientStyle.columns, alignment: .leading, spacing: 12) {
          MacClientField(
            title: "服务器", value: summary.endpoints.joined(separator: "\n"), monospaced: true)
          MacClientField(title: "隧道地址", value: summary.interface, monospaced: true)
          MacClientField(title: "路由范围", value: summary.routeDescription, monospaced: true)
          MacClientField(
            title: "DNS", value: summary.dnsServers.isEmpty ? "系统 DNS" : summary.dnsDescription)
        }
      }

      if !controller.peerStatuses.isEmpty { peersSection }
    } else if controller.selectedProfile == nil {
      MacClientCard(inset: 22, spacing: 12) {
        HStack(spacing: 10) {
          Image(systemName: "doc.badge.plus")
            .font(.system(size: 20))
            .foregroundStyle(MacClientStyle.accent)
          VStack(alignment: .leading, spacing: 2) {
            Text("添加你的第一个服务器配置").font(MacClientStyle.heading)
            Text("导入已有 .toml 文件，或直接从模板创建并编辑。")
              .font(MacClientStyle.small)
              .foregroundStyle(MacClientStyle.secondary)
          }
        }
        HStack(spacing: 10) {
          Button("导入 .toml 文件", systemImage: "square.and.arrow.down") {
            isImportingConfiguration = true
          }
          .buttonStyle(MacClientButtonStyle(kind: .primary))
          .disabled(!controller.canEditNetworkPolicy)

          Button("新建配置", systemImage: "plus") {
            openBlankNewProfileSheet()
          }
          .disabled(!controller.canEditNetworkPolicy)

          Button("密钥生成器", systemImage: "key") {
            isShowingKeyGenerator = true
          }
        }
        Text("提示：也可以直接把 .toml 文件拖拽到本窗口任意位置导入。")
          .font(.system(size: 11.5))
          .foregroundStyle(MacClientStyle.muted)
        if controller.installationState != .installed {
          Button("前往诊断页设置系统扩展", systemImage: "arrow.right") {
            selectedPage = .diagnostics
          }
          .buttonStyle(.link)
        }
      }
    }

    // Connection log stays neatly collapsed at the bottom unless actively connecting or failed.
    connectionLog(expanded: $isShowingConnectionLog, logHeight: 140)

    if isRecovering || controller.selectedProfile == nil { activityNotice }
  }

  // MARK: - Configuration Master-Detail Page

  private var configurationSplitPage: some View {
    HStack(spacing: 0) {
      profileListPane
      Rectangle().fill(MacClientStyle.subtleBorder).frame(width: 1)
      profileEditorPane
    }
  }

  private var profileListPane: some View {
    VStack(spacing: 0) {
      HStack(spacing: 6) {
        Text("配置列表")
          .font(.system(size: 13, weight: .semibold))
        Spacer()
        Button {
          openBlankNewProfileSheet()
        } label: {
          Image(systemName: "plus")
            .font(.system(size: 12, weight: .semibold))
            .frame(width: 24, height: 24)
        }
        .buttonStyle(.plain)
        .background(MacClientStyle.card, in: RoundedRectangle(cornerRadius: 6))
        .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(MacClientStyle.fieldBorder) }
        .disabled(!controller.canEditNetworkPolicy)
        .help("新建配置（从模板或粘贴 TOML）")
        .keyboardShortcut("n")

        Button {
          isImportingConfiguration = true
        } label: {
          Image(systemName: "square.and.arrow.down")
            .font(.system(size: 11.5, weight: .medium))
            .frame(width: 24, height: 24)
        }
        .buttonStyle(.plain)
        .background(MacClientStyle.card, in: RoundedRectangle(cornerRadius: 6))
        .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(MacClientStyle.fieldBorder) }
        .disabled(!controller.canEditNetworkPolicy)
        .help("导入 .toml 配置文件")
        .keyboardShortcut("o")
      }
      .padding(.horizontal, 12)
      .frame(height: 54)

      Divider().opacity(0.6)

      if controller.profiles.isEmpty {
        VStack(spacing: 10) {
          Spacer()
          Image(systemName: "tray")
            .font(.system(size: 24))
            .foregroundStyle(MacClientStyle.muted)
          Text("暂无配置")
            .font(MacClientStyle.small)
            .foregroundStyle(MacClientStyle.secondary)
          Text("点右上角 + 新建，或直接拖入 .toml 文件")
            .font(.system(size: 11))
            .foregroundStyle(MacClientStyle.muted)
            .multilineTextAlignment(.center)
          Spacer()
        }
        .padding(.horizontal, 16)
      } else {
        ScrollView {
          LazyVStack(spacing: 4) {
            ForEach(controller.profiles) { profile in
              let isSelected = profile.id == controller.selectedProfileID
              Button {
                requestProfileSelection(profile.id, reconnectIfConnected: false)
              } label: {
                VStack(alignment: .leading, spacing: 4) {
                  HStack(spacing: 6) {
                    Text(profile.name)
                      .font(.system(size: 12.5, weight: isSelected ? .semibold : .medium))
                      .foregroundStyle(
                        isSelected ? MacClientStyle.accent : MacClientStyle.primary
                      )
                      .lineLimit(1)
                    Spacer(minLength: 4)
                    MacClientBadge(
                      text: shortPolicyTitle(profile.routePolicy),
                      color: isSelected ? MacClientStyle.accent : MacClientStyle.secondary
                    )
                  }
                  if !profile.endpointSummary.isEmpty {
                    Text(profile.endpointSummary)
                      .font(MacClientStyle.monoSmall)
                      .foregroundStyle(MacClientStyle.muted)
                      .lineLimit(1)
                      .truncationMode(.middle)
                  }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                  isSelected ? MacClientStyle.accent.opacity(0.11) : .clear,
                  in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .overlay {
                  if isSelected {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                      .strokeBorder(MacClientStyle.accent.opacity(0.25), lineWidth: 1)
                  }
                }
                .contentShape(Rectangle())
              }
              .buttonStyle(.plain)
              .opacity(!controller.canEditNetworkPolicy && !isSelected ? 0.55 : 1)
              .contextMenu {
                Group {
                  Button("复制一份") {
                    controller.selectProfile(profile.id)
                    controller.duplicateSelectedProfile()
                  }
                  .disabled(!controller.canEditNetworkPolicy)
                  Button("导出为 .toml 文件") {
                    exportProfile(profile)
                  }
                  Divider()
                  Button("删除配置", role: .destructive) {
                    pendingDeleteProfile = profile
                  }
                  .disabled(!controller.canEditNetworkPolicy)
                }
                .buttonStyle(.automatic)
                .font(nil)
              }
            }
          }
          .padding(8)
        }
      }

      Divider().opacity(0.6)
      Text("支持直接拖入 .toml 导入")
        .font(.system(size: 10.5))
        .foregroundStyle(MacClientStyle.muted)
        .padding(.vertical, 8)
    }
    .frame(width: 212)
    .frame(maxHeight: .infinity)
    .background(MacClientStyle.dataBackground.opacity(0.75))
  }

  private var profileEditorPane: some View {
    VStack(spacing: 0) {
      if let selectedProfile = controller.selectedProfile {
        // Sticky editor top bar
        HStack(spacing: 12) {
          TextField("配置名称", text: $controller.draftName)
            .font(.system(size: 16, weight: .semibold))
            .textFieldStyle(.plain)
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
              controller.canEditNetworkPolicy ? MacClientStyle.card : .clear,
              in: RoundedRectangle(cornerRadius: 6)
            )
            .overlay {
              if controller.canEditNetworkPolicy {
                RoundedRectangle(cornerRadius: 6)
                  .strokeBorder(MacClientStyle.fieldBorder.opacity(0.7))
              }
            }
            .disabled(!controller.canEditNetworkPolicy)

          MacClientBadge(
            text: profileModeBadgeTitle,
            color: (controller.isFullTunnelSelected
              || controller.configurationSummary?.ipv6Policy == .tunneled)
              ? MacClientStyle.accent : MacClientStyle.secondary
          )
          .help("路由与 IPv6 模式由 TOML 中的 address_v6 和 allowed_ips 自动决定")

          Menu {
            Group {
              Button("复制此配置") {
                controller.duplicateSelectedProfile()
              }
              .disabled(!controller.canEditNetworkPolicy)
              Button("导出为 .toml 文件") {
                exportProfile(selectedProfile)
              }
              Divider()
              Button("删除此配置", role: .destructive) {
                pendingDeleteProfile = selectedProfile
              }
              .disabled(!controller.canEditNetworkPolicy)
            }
            .buttonStyle(.automatic)
            .font(nil)
          } label: {
            Image(systemName: "ellipsis.circle")
              .font(.system(size: 15))
              .foregroundStyle(MacClientStyle.secondary)
          }
          .menuStyle(.borderlessButton)
          .menuIndicator(.hidden)
          .fixedSize()
        }
        .padding(.horizontal, 20)
        .frame(height: 54)

        Divider().opacity(0.6)

        // Unified editor body: summary + DNS + TOML source in one clear view
        VStack(alignment: .leading, spacing: 12) {
          editorStatusBanners
          profileSummaryAndDNSCard
          tomlEditorView
        }
        .padding(20)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

        Divider().opacity(0.6)

        // Sticky bottom save bar — never scrolls out of sight
        editorSaveBar
      } else {
        VStack(spacing: 14) {
          Spacer()
          Image(systemName: "slider.horizontal.3")
            .font(.system(size: 32))
            .foregroundStyle(MacClientStyle.muted)
          Text("未选择任何配置")
            .font(MacClientStyle.heading)
          Text("导入已有 .toml 文件，或点击新建直接编辑配置。")
            .font(MacClientStyle.small)
            .foregroundStyle(MacClientStyle.secondary)
          HStack(spacing: 10) {
            Button("导入 .toml", systemImage: "square.and.arrow.down") {
              isImportingConfiguration = true
            }
            .buttonStyle(MacClientButtonStyle(kind: .primary))
            Button("新建配置", systemImage: "plus") {
              openBlankNewProfileSheet()
            }
          }
          Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  @ViewBuilder
  private var editorStatusBanners: some View {
    if !controller.canEditNetworkPolicy {
      HStack(spacing: 8) {
        Image(systemName: "lock.fill")
          .font(.system(size: 11.5))
          .foregroundStyle(MacClientStyle.accent)
        Text("当前隧道正在运行，配置处于只读状态；断开连接后即可编辑或切换配置。")
          .font(MacClientStyle.small)
          .foregroundStyle(MacClientStyle.secondary)
        Spacer()
      }
      .padding(.horizontal, 12)
      .padding(.vertical, 9)
      .background(MacClientStyle.accent.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    if let validationError = controller.configurationValidationError {
      HStack(alignment: .top, spacing: 8) {
        Image(systemName: "exclamationmark.circle.fill")
          .foregroundStyle(MacClientStyle.warning)
        Text(validationError)
          .font(MacClientStyle.small)
          .foregroundStyle(MacClientStyle.warningText)
          .fixedSize(horizontal: false, vertical: true)
        Spacer(minLength: 0)
      }
      .padding(12)
      .background(MacClientStyle.warningBackground, in: RoundedRectangle(cornerRadius: 8))
      .overlay {
        RoundedRectangle(cornerRadius: 8)
          .strokeBorder(MacClientStyle.warning.opacity(0.35), lineWidth: 1)
      }
    }
  }

  private var profileSummaryAndDNSCard: some View {
    MacClientCard(inset: 14, spacing: 10) {
      HStack(alignment: .top, spacing: 16) {
        compactSummaryItem(
          title: "服务器",
          value: controller.configurationSummary?.endpoints.first ?? "待校验"
        )
        compactSummaryItem(
          title: "隧道地址",
          value: controller.configurationSummary?.interface ?? "—"
        )
        compactSummaryItem(
          title: "协议 / MTU",
          value: controller.configurationSummary.map { "\($0.transport) · \($0.mtu)" } ?? "—"
        )
      }

      Divider().opacity(0.6)

      HStack(spacing: 10) {
        Text("DNS")
          .font(MacClientStyle.label)
          .foregroundStyle(MacClientStyle.secondary)
          .frame(width: 34, alignment: .leading)
        TextField(
          controller.canConfigureDNS ? "例如：1.1.1.1, 8.8.8.8（留空使用系统 DNS）" : "仅 /32 指定主机模式不修改系统 DNS",
          text: Binding(
            get: { controller.dnsServersText },
            set: { controller.updateDNSServersText($0) }
          )
        )
        .font(MacClientStyle.mono)
        .textFieldStyle(.plain)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(MacClientStyle.dataBackground, in: RoundedRectangle(cornerRadius: 6))
        .overlay {
          RoundedRectangle(cornerRadius: 6).strokeBorder(MacClientStyle.fieldBorder)
        }
        .disabled(!controller.canEditNetworkPolicy || !controller.canConfigureDNS)
        .help("多个 IPv4 地址可用逗号或空格分隔；与下方 TOML 中的 [interface].dns 实时双向同步。")
      }
    }
  }

  private func compactSummaryItem(title: String, value: String) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(title)
        .font(.system(size: 10.5, weight: .medium))
        .foregroundStyle(MacClientStyle.muted)
      Text(value)
        .font(MacClientStyle.monoSmall)
        .foregroundStyle(MacClientStyle.primary)
        .lineLimit(1)
        .truncationMode(.middle)
        .textSelection(.enabled)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private var tomlEditorView: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 10) {
        Text("TOML 配置")
          .font(MacClientStyle.heading)
        Text("路由模式由 allowed_ips 自动决定，修改后按 ⌘S 保存")
          .font(.system(size: 11))
          .foregroundStyle(MacClientStyle.muted)
          .lineLimit(1)
        Spacer()
        Button {
          insertFreshKeysIntoDraftTOML()
        } label: {
          HStack(spacing: 5) {
            Image(systemName: "key")
              .font(.system(size: 11))
            Text("生成并填入新密钥")
          }
        }
        .disabled(!controller.canEditNetworkPolicy)
      }

      MacClientCodeEditor(
        text: Binding(
          get: { controller.draftTOML },
          set: { controller.updateDraftTOML($0) }
        ),
        isEditable: controller.canEditNetworkPolicy
      )
      .background(MacClientStyle.card, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 8, style: .continuous)
          .strokeBorder(MacClientStyle.fieldBorder, lineWidth: 1)
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
  }

  private var editorSaveBar: some View {
    HStack(spacing: 10) {
      if controller.isValidatingConfiguration {
        ProgressView().controlSize(.small)
        Text("正在校验配置与解析服务器…")
          .font(MacClientStyle.small)
          .foregroundStyle(MacClientStyle.secondary)
      } else if controller.hasUnsavedChanges {
        Circle().fill(MacClientStyle.warning).frame(width: 7, height: 7)
        Text("有未保存的更改")
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(MacClientStyle.warningText)
      } else {
        Image(systemName: "checkmark.circle.fill")
          .font(.system(size: 12))
          .foregroundStyle(MacClientStyle.healthy)
        Text("已保存并与系统 VPN 同步")
          .font(MacClientStyle.small)
          .foregroundStyle(MacClientStyle.secondary)
      }

      Spacer()

      if controller.hasUnsavedChanges && controller.canEditNetworkPolicy {
        Button("还原") {
          controller.revertDraftChanges()
        }
      }

      if controller.hasUnsavedChanges && controller.canConnect {
        Button("保存并连接") {
          controller.saveVPNConfiguration(thenConnect: true)
        }
      }

      Button("保存配置") {
        controller.saveVPNConfiguration(thenConnect: false)
      }
      .buttonStyle(MacClientButtonStyle(kind: .primary))
      .disabled(!controller.canEditNetworkPolicy || controller.draftTOML.isEmpty)
      .keyboardShortcut("s")
    }
    .padding(.horizontal, 20)
    .padding(.vertical, 11)
    .background(MacClientStyle.card.opacity(0.92))
  }

  // MARK: - Diagnostics Page

  private var diagnosticsPage: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 10) {
        Image(systemName: statusSymbol)
        Text(statusTitle).fontWeight(.medium)
        Spacer()
        if let profile = controller.selectedProfile {
          Text(profile.name)
            .font(MacClientStyle.small)
            .foregroundStyle(MacClientStyle.secondary)
        }
      }
      .font(.callout)
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(.horizontal, 14)
      .padding(.vertical, 10)
      .foregroundStyle(isRecovering ? MacClientStyle.warningText : statusColor)
      .background(
        isRecovering ? MacClientStyle.warningBackground : statusColor.opacity(0.09),
        in: RoundedRectangle(cornerRadius: 9, style: .continuous)
      )
      .overlay {
        RoundedRectangle(cornerRadius: 9, style: .continuous)
          .strokeBorder(statusColor.opacity(0.2))
      }

      MacClientCard(inset: 16, spacing: 12) {
        Text("系统状态").font(MacClientStyle.heading)
        LazyVGrid(columns: MacClientStyle.columns, alignment: .leading, spacing: 12) {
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

      MacClientCard(inset: 16, spacing: 8) {
        Text("维护").font(MacClientStyle.heading).padding(.bottom, 2)
        MacClientValueRow(title: "客户端版本", value: appVersion)
        Divider().opacity(0.6)
        MacClientValueRow(
          title: "已启用 / 随 App 提供的扩展版本",
          value:
            "\(controller.installedExtensionBuild ?? "—") / \(controller.bundledExtensionBuild ?? "—")"
        )
        Divider().opacity(0.6)
        MacClientValueRow(
          title: "扩展标识", value: SystemExtensionConstants.extensionBundleIdentifier, monospaced: true
        )
        Divider().opacity(0.6)
        HStack {
          if controller.extensionIsCurrent {
            Label("驱动已激活且版本一致，启动与连接时自动维护", systemImage: "checkmark.circle.fill")
              .font(.caption)
              .foregroundStyle(MacClientStyle.healthy)
            Spacer(minLength: 8)
          } else {
            if controller.installationState == .awaitingApproval {
              Text("请在“系统设置 → 通用 → 登录项与扩展”中允许 HushWire 驱动。")
                .font(.caption).foregroundStyle(MacClientStyle.secondary)
            } else if !controller.canEditNetworkPolicy {
              Text("断开连接后将自动更新驱动。").font(.caption).foregroundStyle(MacClientStyle.secondary)
            } else {
              Text("驱动尚未就绪，可在此重试或在连接页直接点连接自动激活。")
                .font(.caption).foregroundStyle(MacClientStyle.secondary)
            }
            Spacer(minLength: 8)
            Button("重新激活驱动") {
              controller.requestSystemExtensionActivation()
            }
            .disabled(!controller.canEditNetworkPolicy)
          }
        }
        .padding(.top, 2)
      }

      connectionLog(expanded: .constant(true), logHeight: 220)
      activityNotice

      HStack {
        Spacer()
        VStack(spacing: 5) {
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
          Text("已自动过滤私钥与 PSK").font(.caption).foregroundStyle(MacClientStyle.muted)
        }
        Spacer()
      }
      .padding(.top, 4)
    }
  }

  // MARK: - Shared Components

  private var peersSection: some View {
    MacClientCard(inset: 16, spacing: 10) {
      Text("对端会话").font(MacClientStyle.heading)
      ForEach(controller.peerStatuses) { peer in
        ViewThatFits(in: .horizontal) {
          HStack(spacing: 20) {
            inlineField("名称", value: peer.name)
            inlineField("端点", value: peer.endpoint ?? "等待确认")
            inlineField("最近认证流量", value: peer.healthDescription)
          }
          VStack(alignment: .leading, spacing: 6) {
            inlineField("名称", value: peer.name)
            inlineField("端点", value: peer.endpoint ?? "等待确认")
            inlineField("最近认证流量", value: peer.healthDescription)
          }
        }
        if peer.id != controller.peerStatuses.last?.id { Divider().opacity(0.6) }
      }
    }
  }

  private var activityNotice: some View {
    HStack(alignment: .top, spacing: 7) {
      Image(systemName: "info.circle")
      Text(HushWireConnectionFeedback.safeText(controller.activity))
        .textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
    }
    .font(.caption).foregroundStyle(MacClientStyle.muted)
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private func connectionLog(expanded: Binding<Bool>, logHeight: CGFloat) -> some View {
    MacClientCard(inset: 14, spacing: 10) {
      DisclosureGroup(isExpanded: expanded) {
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text("最近 150 条事件 · 已自动隐藏密钥")
              .font(.system(size: 11)).foregroundStyle(MacClientStyle.muted)
            Spacer()
            Button(copiedLog ? "已复制" : "复制日志") {
              NSPasteboard.general.clearContents()
              copiedLog = NSPasteboard.general.setString(
                controller.feedback.logText, forType: .string)
              Task { @MainActor in
                try? await Task.sleep(for: .seconds(2))
                copiedLog = false
              }
            }
            .controlSize(.small)
            .disabled(controller.feedback.entries.isEmpty)
            Button("清空") { controller.clearConnectionLog() }
              .controlSize(.small)
              .disabled(controller.feedback.entries.isEmpty)
          }
          ScrollViewReader { proxy in
            ScrollView {
              LazyVStack(alignment: .leading, spacing: 5) {
                if controller.feedback.entries.isEmpty {
                  Text("点击连接后，这里将显示配置校验、扩展启动、认证与最终结果。")
                    .foregroundStyle(MacClientStyle.muted)
                }
                ForEach(controller.feedback.entries) { entry in
                  HStack(alignment: .top, spacing: 8) {
                    Text(entry.date, format: .dateTime.hour().minute().second())
                      .foregroundStyle(MacClientStyle.muted).fixedSize()
                    Text("[\(entry.source)] \(entry.message)")
                      .frame(maxWidth: .infinity, alignment: .leading)
                  }
                  .id(entry.id)
                }
              }
              .font(MacClientStyle.monoSmall)
              .textSelection(.enabled)
              .padding(10)
            }
            .frame(height: logHeight)
            .background(MacClientStyle.dataBackground, in: RoundedRectangle(cornerRadius: 7))
            .onAppear {
              if let last = controller.feedback.entries.last?.id {
                proxy.scrollTo(last, anchor: .bottom)
              }
            }
            .onChange(of: controller.feedback.entries.last?.id) { _, last in
              if let last { proxy.scrollTo(last, anchor: .bottom) }
            }
          }
        }
        .padding(.top, 8)
      } label: {
        HStack {
          Text("连接日志").font(MacClientStyle.heading)
          if !controller.feedback.entries.isEmpty {
            MacClientBadge(text: "\(controller.feedback.entries.count)")
          }
          Spacer()
          if controller.feedback.isConnecting {
            Text("已等待 \(controller.feedback.elapsedSeconds) 秒")
              .font(MacClientStyle.small).foregroundStyle(MacClientStyle.secondary)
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
      Button(
        controller.vpnStatus == .disconnecting
          ? "正在断开…"
          : (!controller.extensionIsCurrent && controller.canConnect ? "激活并连接" : "连接")
      ) {
        controller.requestConnection()
      }
      .buttonStyle(MacClientButtonStyle(kind: .primary))
      .disabled(!controller.canConnect || controller.selectedProfileID == nil)
    }
  }

  private func trafficCard(title: String, symbol: String, bytes: UInt64) -> some View {
    MacClientCard(inset: 14, spacing: 6) {
      HStack(spacing: 6) {
        Image(systemName: symbol)
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(controller.providerReady ? MacClientStyle.accent : MacClientStyle.muted)
        Text(title)
          .font(MacClientStyle.label)
          .foregroundStyle(MacClientStyle.secondary)
        Spacer()
      }
      Text(
        controller.providerReady
          ? ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .binary)
          : "—"
      )
      .font(.custom("JetBrainsMono-Regular", size: 20)).monospacedDigit()
      .foregroundStyle(controller.providerReady ? MacClientStyle.primary : MacClientStyle.muted)
    }
  }

  private func inlineField(_ title: String, value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 6) {
      Text(title).font(MacClientStyle.label).foregroundStyle(MacClientStyle.muted).fixedSize()
      Text(value).font(MacClientStyle.monoSmall).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var dropOverlay: some View {
    ZStack {
      Color.black.opacity(0.18).ignoresSafeArea()
      VStack(spacing: 10) {
        Image(systemName: "square.and.arrow.down.fill")
          .font(.system(size: 32))
          .foregroundStyle(MacClientStyle.accent)
        Text("松开以导入 HushWire 配置 (.toml)")
          .font(.system(size: 15, weight: .semibold))
      }
      .padding(28)
      .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 14, style: .continuous)
          .strokeBorder(
            MacClientStyle.accent, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
      }
    }
  }

  // MARK: - Actions & Helpers

  private func openBlankNewProfileSheet() {
    newProfileSeedName = "新服务器"
    newProfileSeedTOML = HushWireMacProfileStore.templateTOML()
    isShowingNewProfileSheet = true
  }

  private func requestProfileSelection(_ profileID: UUID, reconnectIfConnected: Bool) {
    guard profileID != controller.selectedProfileID else { return }
    if !controller.canEditNetworkPolicy {
      if reconnectIfConnected {
        controller.switchProfileAndReconnect(profileID)
      }
      return
    }
    if controller.hasUnsavedChanges {
      pendingSwitchProfileID = profileID
      return
    }
    controller.selectProfile(profileID)
  }

  private func insertFreshKeysIntoDraftTOML() {
    let pair = HushWireGeneratedKeyPair.generate()
    var updated = controller.draftTOML
    if let range = updated.range(
      of: #"(?m)^\s*private_key\s*=\s*"[^"]*""#, options: .regularExpression)
    {
      updated.replaceSubrange(range, with: "private_key = \"\(pair.privateKey)\"")
    }
    if let range = updated.range(of: #"(?m)^\s*psk\s*=\s*"[^"]*""#, options: .regularExpression) {
      updated.replaceSubrange(range, with: "psk = \"\(pair.psk)\"")
    }
    controller.draftTOML = updated
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(pair.publicKey, forType: .string)
  }

  private func exportProfile(_ profile: HushWireMacProfile) {
    let data: Data
    if profile.id == controller.selectedProfileID && !controller.draftTOML.isEmpty {
      data = Data(controller.draftTOML.utf8)
    } else if let stored = try? HushWireMacProfileStore.loadConfiguration(for: profile.id),
      !stored.isEmpty
    {
      data = stored
    } else {
      controller.reportActivity("导出失败：未找到配置「\(profile.name)」的 TOML 内容。")
      return
    }

    let sanitizedName = profile.name
      .replacingOccurrences(of: "/", with: "-")
      .replacingOccurrences(of: ":", with: "-")
      .trimmingCharacters(in: .whitespacesAndNewlines)
    let fileName = (sanitizedName.isEmpty ? "hushwire" : sanitizedName) + ".toml"

    // Defer presentation by one turn so any active context menu finishes dismissing first.
    DispatchQueue.main.async {
      let panel = NSSavePanel()
      panel.title = "导出 HushWire 配置"
      panel.allowedContentTypes = [
        UTType(filenameExtension: "toml", conformingTo: .plainText) ?? .plainText
      ]
      panel.allowsOtherFileTypes = true
      panel.nameFieldStringValue = fileName
      panel.canCreateDirectories = true

      let handleResponse: (NSApplication.ModalResponse) -> Void = { response in
        guard response == .OK, let url = panel.url else { return }
        do {
          try data.write(to: url, options: [.atomic])
          controller.reportActivity("已导出配置「\(profile.name)」至 \(url.lastPathComponent)。")
        } catch {
          controller.reportActivity("导出配置失败：\(error.localizedDescription)")
        }
      }

      if let window = NSApp.keyWindow ?? NSApp.mainWindow {
        panel.beginSheetModal(for: window, completionHandler: handleResponse)
      } else {
        panel.begin(completionHandler: handleResponse)
      }
    }
  }

  private func handleDroppedFiles(_ providers: [NSItemProvider]) -> Bool {
    guard controller.canEditNetworkPolicy else { return false }
    guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier("public.file-url") })
    else { return false }
    provider.loadItem(forTypeIdentifier: "public.file-url", options: nil) { item, _ in
      let url: URL?
      if let data = item as? Data {
        url = URL(dataRepresentation: data, relativeTo: nil)
      } else {
        url = item as? URL
      }
      guard let url else { return }
      Task { @MainActor in
        controller.importConfiguration(from: url)
        selectedPage = .configuration
      }
    }
    return true
  }

  private func configurationPolicyTitle(_ policy: HushWireRoutePolicy) -> String {
    switch policy {
    case .hostRoutesOnly: "指定主机"
    case .splitRoutes: "自定义分流"
    case .fullTunnel: "全局"
    }
  }

  private func shortPolicyTitle(_ policy: HushWireRoutePolicy) -> String {
    switch policy {
    case .hostRoutesOnly: "指定"
    case .splitRoutes: "分流"
    case .fullTunnel: "全局"
    }
  }

  private var compactStatusDetail: String {
    if controller.feedback.failure != nil { return "请查看下方原因与连接日志。" }
    if controller.feedback.isConnecting { return controller.feedback.phase.title }
    if controller.vpnStatus == .connected && controller.providerReady && !isRecovering {
      return "隧道已就绪，正在按当前策略加密转发流量。"
    }
    if controller.vpnStatus == .disconnected || controller.vpnStatus == .invalid {
      return controller.selectedProfile == nil ? "导入或新建配置后即可连接。" : "已就绪，点击右侧按钮建立连接。"
    }
    return statusDetail
  }

  private var profileModeBadgeTitle: String {
    let base = configurationPolicyTitle(controller.selectedRoutePolicy)
    if controller.configurationSummary?.ipv6Policy == .tunneled {
      return "\(base) · IPv4/IPv6 双栈"
    }
    if controller.isFullTunnelSelected {
      return "\(base) · IPv6 阻断"
    }
    return base
  }

  private var ipv6Description: String {
    controller.ipv6Status.description(
      tunnelReady: controller.providerReady,
      fullTunnel: controller.isFullTunnelSelected,
      expectsTunneledIPv6: controller.configurationSummary?.ipv6Policy == .tunneled
    )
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
    return MacClientStyle.muted
  }

  private var statusSymbol: String {
    if controller.feedback.failure != nil { return "exclamationmark.shield" }
    if isRecovering { return "arrow.triangle.2.circlepath" }
    if controller.vpnStatus == .connected && controller.providerReady {
      return "checkmark.shield.fill"
    }
    if controller.vpnStatus == .connecting || controller.vpnStatus == .disconnecting
      || controller.vpnStatus == .connected || controller.feedback.isConnecting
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

  private var appVersion: String {
    Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "开发版"
  }

  private var diagnosticsReport: String {
    HushWireRedactor.redact(
      [
        "HushWire macOS \(appVersion)",
        "Profile: \(controller.selectedProfile?.name ?? "未配置")",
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

// MARK: - New Profile Sheet

private struct NewProfileSheet: View {
  @Environment(\.dismiss) private var dismiss
  @ObservedObject var controller: SystemExtensionController
  @State private var name: String
  @State private var tomlText: String
  @State private var errorMessage: String?
  @State private var isSubmitting = false

  init(controller: SystemExtensionController, initialName: String, initialTOML: String) {
    self.controller = controller
    _name = State(initialValue: initialName)
    _tomlText = State(initialValue: initialTOML)
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text("新建服务器配置")
            .font(.system(size: 16, weight: .semibold))
          Text("粘贴或编辑 TOML，创建时将自动匹配路由模式并同步至系统 VPN。")
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
        }
        Spacer()
        Button("从剪贴板粘贴") {
          if let text = NSPasteboard.general.string(forType: .string), !text.isEmpty {
            tomlText = text
          }
        }
        .controlSize(.small)
      }

      HStack(spacing: 10) {
        Text("名称")
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(.secondary)
        TextField("例如：东京节点 / 公司内网", text: $name)
          .textFieldStyle(.roundedBorder)
      }

      MacClientCodeEditor(text: $tomlText, isEditable: !isSubmitting)
        .background(MacClientStyle.dataBackground, in: RoundedRectangle(cornerRadius: 8))
        .overlay {
          RoundedRectangle(cornerRadius: 8).strokeBorder(MacClientStyle.fieldBorder)
        }
        .frame(minHeight: 280)

      if let errorMessage {
        HStack(spacing: 6) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(MacClientStyle.danger)
          Text(errorMessage)
            .font(.system(size: 12))
            .foregroundStyle(MacClientStyle.danger)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      HStack {
        Button("生成随机密钥填入") {
          let pair = HushWireGeneratedKeyPair.generate()
          tomlText = HushWireMacProfileStore.templateTOML(
            privateKey: pair.privateKey, psk: pair.psk)
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(pair.publicKey, forType: .string)
          errorMessage = "已填入新私钥和 PSK，对应公钥已复制到剪贴板。"
        }
        Spacer()
        Button("取消") { dismiss() }
          .keyboardShortcut(.cancelAction)
        Button("校验并创建") {
          isSubmitting = true
          errorMessage = nil
          controller.createProfile(name: name, tomlText: tomlText) { error in
            isSubmitting = false
            if let error {
              errorMessage = error
            } else {
              dismiss()
            }
          }
        }
        .buttonStyle(MacClientButtonStyle(kind: .primary))
        .disabled(isSubmitting || tomlText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        .keyboardShortcut(.defaultAction)
      }
    }
    .padding(20)
    .frame(width: 560, height: 470)
  }
}
