import AppKit
import CoreText
import SwiftUI

enum MacClientStyle {
  static let accent = adaptive(light: 0x0A60FF, dark: 0x5B9BFF)
  static let action = adaptive(light: 0x0A60FF, dark: 0x3B82F6)
  static let healthy = adaptive(light: 0x0D8A6A, dark: 0x4ADE80)
  static let warning = adaptive(light: 0xD97706, dark: 0xFBBF24)
  static let warningBackground = adaptive(light: 0xFEF3C7, dark: 0x3B2B12)
  static let warningText = adaptive(light: 0x92400E, dark: 0xFCD34D)
  static let danger = adaptive(light: 0xDC2626, dark: 0xF87171)
  static let dangerBackground = adaptive(light: 0xFEE2E2, dark: 0x3B181A)
  static let primary = adaptive(light: 0x16181D, dark: 0xF3F4F6)
  static let secondary = adaptive(light: 0x525866, dark: 0xA6AEBC)
  static let muted = adaptive(light: 0x7E8594, dark: 0x7D8596)
  static let sidebar = adaptive(light: 0xF2F3F6, dark: 0x1D1F23)
  static let card = adaptive(light: 0xFFFFFF, dark: 0x25282E)
  static let dataBackground = adaptive(light: 0xF5F6F8, dark: 0x1C1E23)
  static let fieldBorder = adaptive(light: 0xD8DCE4, dark: 0x3B404C)
  static let subtleBorder = adaptive(light: 0xE5E7EB, dark: 0x323640)

  static let heading = Font.custom("Inter-Regular", size: 14).weight(.semibold)
  static let label = Font.custom("Inter-Regular", size: 11).weight(.medium)
  static let mono = Font.custom("JetBrainsMono-Regular", size: 12)
  static let monoSmall = Font.custom("JetBrainsMono-Regular", size: 11)
  static let small = Font.custom("Inter-Regular", size: 12)
  static let body = Font.custom("Inter-Regular", size: 13)
  static let pageTitle = Font.custom("Inter-Regular", size: 22).weight(.semibold)

  static func registerFonts(at directory: URL? = nil) {
    for name in ["Inter", "JetBrainsMono"] {
      let url =
        directory?.appendingPathComponent("\(name).ttf")
        ?? Bundle.main.url(forResource: name, withExtension: "ttf")
      if let url { CTFontManagerRegisterFontsForURL(url as CFURL, .process, nil) }
    }
  }

  private static func adaptive(light: UInt32, dark: UInt32) -> Color {
    Color(
      nsColor: NSColor(name: nil) { appearance in
        let rgb = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
        return NSColor(
          red: CGFloat((rgb >> 16) & 255) / 255,
          green: CGFloat((rgb >> 8) & 255) / 255,
          blue: CGFloat(rgb & 255) / 255, alpha: 1)
      })
  }

  static let canvas = Color(
    nsColor: NSColor(name: nil) { appearance in
      appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
        ? NSColor(red: 25 / 255, green: 27 / 255, blue: 31 / 255, alpha: 1)
        : NSColor(red: 247 / 255, green: 248 / 255, blue: 250 / 255, alpha: 1)
    })

  static let columns = [
    GridItem(.flexible(), alignment: .topLeading),
    GridItem(.flexible(), alignment: .topLeading),
  ]
}

/// Native macOS vibrancy material for the sidebar.
struct MacClientVisualEffectBackground: NSViewRepresentable {
  var material: NSVisualEffectView.Material = .sidebar
  var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow

  func makeNSView(context: Context) -> NSVisualEffectView {
    let view = NSVisualEffectView()
    view.material = material
    view.blendingMode = blendingMode
    view.state = .followsWindowActiveState
    return view
  }

  func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
    nsView.material = material
    nsView.blendingMode = blendingMode
  }
}

struct MacClientCard<Content: View>: View {
  var inset: CGFloat = 16
  var radius: CGFloat = 10
  var spacing: CGFloat = 12
  @ViewBuilder var content: Content

  var body: some View {
    VStack(alignment: .leading, spacing: spacing) {
      content
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(inset)
    .background {
      RoundedRectangle(cornerRadius: radius, style: .continuous)
        .fill(MacClientStyle.card)
        .shadow(color: .black.opacity(0.035), radius: 3, y: 1)
    }
    .overlay {
      RoundedRectangle(cornerRadius: radius, style: .continuous)
        .strokeBorder(MacClientStyle.subtleBorder, lineWidth: 1)
    }
  }
}

struct MacClientBadge: View {
  let text: String
  var color: Color = MacClientStyle.secondary
  var background: Color?

  var body: some View {
    Text(text)
      .font(.system(size: 10.5, weight: .medium))
      .foregroundStyle(color)
      .padding(.horizontal, 7)
      .padding(.vertical, 2.5)
      .background(background ?? color.opacity(0.12), in: Capsule())
  }
}

struct MacClientField: View {
  let title: String
  let value: String
  var monospaced = false

  var body: some View {
    VStack(alignment: .leading, spacing: 3) {
      Text(title).font(MacClientStyle.label).foregroundStyle(MacClientStyle.muted)
        .frame(minHeight: 14, alignment: .leading)
      Text(value)
        .font(monospaced ? MacClientStyle.mono : MacClientStyle.small)
        .frame(minHeight: 17, alignment: .leading)
        .textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .accessibilityElement(children: .combine)
  }
}

struct MacClientValueRow: View {
  let title: String
  let value: String
  var monospaced = false

  var body: some View {
    ViewThatFits(in: .horizontal) {
      HStack(alignment: .firstTextBaseline, spacing: 20) {
        Text(title).foregroundStyle(MacClientStyle.secondary).fixedSize()
        Spacer(minLength: 8)
        valueText.fixedSize().multilineTextAlignment(.trailing)
      }
      VStack(alignment: .leading, spacing: 4) {
        Text(title).foregroundStyle(MacClientStyle.secondary)
        valueText.fixedSize(horizontal: false, vertical: true)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .font(.system(size: 12.5))
    .padding(.vertical, 3)
    .accessibilityElement(children: .combine)
  }

  private var valueText: some View {
    Text(value)
      .font(monospaced ? MacClientStyle.mono : .system(size: 12.5))
      .textSelection(.enabled)
  }
}

struct MacClientButtonStyle: ButtonStyle {
  enum Kind { case secondary, primary, outline, destructive }
  var kind: Kind = .secondary
  @Environment(\.isEnabled) private var isEnabled

  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .font(.system(size: 12.5, weight: kind == .primary || kind == .outline ? .medium : .regular))
      .foregroundStyle(foregroundColor)
      .padding(.horizontal, kind == .outline ? 16 : 12)
      .frame(minHeight: kind == .outline ? 32 : 28)
      .background(backgroundColor, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(
          borderColor,
          lineWidth: kind == .outline ? 1.5 : 1)
      }
      .opacity(!isEnabled ? 0.42 : configuration.isPressed ? 0.78 : 1)
  }

  private var foregroundColor: Color {
    switch kind {
    case .primary: .white
    case .outline: MacClientStyle.accent
    case .destructive: MacClientStyle.danger
    case .secondary: MacClientStyle.primary
    }
  }

  private var backgroundColor: Color {
    switch kind {
    case .primary: MacClientStyle.action
    case .destructive: MacClientStyle.danger.opacity(0.08)
    case .secondary, .outline: MacClientStyle.card
    }
  }

  private var borderColor: Color {
    switch kind {
    case .primary: .clear
    case .outline: MacClientStyle.accent
    case .destructive: MacClientStyle.danger.opacity(0.28)
    case .secondary: MacClientStyle.fieldBorder
    }
  }
}

/// Plain-text monospaced TOML editor that disables macOS smart quotes, smart
/// dashes, and spell correction so hand-edited configurations stay valid.
struct MacClientCodeEditor: NSViewRepresentable {
  @Binding var text: String
  var isEditable: Bool = true

  func makeCoordinator() -> Coordinator {
    Coordinator(self)
  }

  func makeNSView(context: Context) -> NSScrollView {
    let scrollView = NSScrollView()
    scrollView.hasVerticalScroller = true
    scrollView.hasHorizontalScroller = false
    scrollView.autohidesScrollers = true
    scrollView.drawsBackground = false

    let textView = NSTextView()
    textView.delegate = context.coordinator
    textView.isRichText = false
    textView.allowsUndo = true
    textView.isAutomaticQuoteSubstitutionEnabled = false
    textView.isAutomaticDashSubstitutionEnabled = false
    textView.isAutomaticTextReplacementEnabled = false
    textView.isAutomaticSpellingCorrectionEnabled = false
    textView.isContinuousSpellCheckingEnabled = false
    textView.isGrammarCheckingEnabled = false
    textView.smartInsertDeleteEnabled = false
    textView.usesFindBar = true
    textView.drawsBackground = false
    textView.font =
      NSFont(name: "JetBrainsMono-Regular", size: 12)
      ?? NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    textView.textColor = NSColor.labelColor
    textView.insertionPointColor = NSColor.controlAccentColor
    textView.textContainerInset = NSSize(width: 8, height: 10)
    textView.minSize = NSSize(width: 0, height: 0)
    textView.maxSize = NSSize(
      width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
    textView.isVerticallyResizable = true
    textView.isHorizontallyResizable = false
    textView.autoresizingMask = [.width]
    textView.textContainer?.widthTracksTextView = true
    textView.string = text
    textView.isEditable = isEditable

    scrollView.documentView = textView
    return scrollView
  }

  func updateNSView(_ scrollView: NSScrollView, context: Context) {
    guard let textView = scrollView.documentView as? NSTextView else { return }
    context.coordinator.parent = self
    if textView.isEditable != isEditable {
      textView.isEditable = isEditable
    }
    if textView.string != text {
      let selected = textView.selectedRanges
      textView.string = text
      textView.selectedRanges = selected
    }
  }

  final class Coordinator: NSObject, NSTextViewDelegate {
    var parent: MacClientCodeEditor

    init(_ parent: MacClientCodeEditor) {
      self.parent = parent
    }

    func textDidChange(_ notification: Notification) {
      guard let textView = notification.object as? NSTextView else { return }
      if parent.text != textView.string {
        parent.text = textView.string
      }
    }
  }
}
