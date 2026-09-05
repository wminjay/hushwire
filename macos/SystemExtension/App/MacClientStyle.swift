import CoreText
import SwiftUI

enum MacClientStyle {
  static let accent = adaptive(light: 0x0056C6, dark: 0x82B1FF)
  static let action = Color(red: 40 / 255, green: 120 / 255, blue: 1)
  static let healthy = adaptive(light: 0x006B5F, dark: 0x63D9C8)
  static let warning = adaptive(light: 0xD97706, dark: 0xFFB95F)
  static let warningBackground = adaptive(light: 0xFEF3C7, dark: 0x3B2B12)
  static let warningText = adaptive(light: 0x92400E, dark: 0xFFB95F)
  static let primary = adaptive(light: 0x191C1D, dark: 0xF0F1F2)
  static let secondary = adaptive(light: 0x424655, dark: 0xB9BDC8)
  static let muted = adaptive(light: 0x727786, dark: 0x9DA3B2)
  static let sidebar = adaptive(light: 0xF3F4F5, dark: 0x202224)
  static let card = adaptive(light: 0xFFFFFF, dark: 0x26282B)
  static let dataBackground = adaptive(light: 0xF3F4F5, dark: 0x303337)
  static let fieldBorder = adaptive(light: 0xC2C6D7, dark: 0x505665)
  static let heading = Font.custom("Inter-Regular", size: 16).weight(.semibold)
  static let label = Font.custom("Inter-Regular", size: 11).weight(.semibold)
  static let mono = Font.custom("JetBrainsMono-Regular", size: 12)
  static let small = Font.custom("Inter-Regular", size: 12)
  static let body = Font.custom("Inter-Regular", size: 13)
  static let pageTitle = Font.custom("Inter-Regular", size: 26).weight(.semibold)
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
        ? NSColor(calibratedWhite: 0.10, alpha: 1)
        : NSColor(red: 248 / 255, green: 249 / 255, blue: 250 / 255, alpha: 1)
    })
  static let columns = [
    GridItem(.flexible(), alignment: .topLeading), GridItem(.flexible(), alignment: .topLeading),
  ]
}

struct MacClientCard<Content: View>: View {
  var inset: CGFloat = 20
  var radius: CGFloat = 8
  var spacing: CGFloat = 16
  @ViewBuilder var content: Content

  var body: some View {
    VStack(alignment: .leading, spacing: spacing) {
      content
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    // HTML uses border-box: the 1 px border sits outside its content padding.
    .padding(inset + 1)
    .background {
      RoundedRectangle(cornerRadius: radius).fill(MacClientStyle.card)
        .shadow(color: .black.opacity(0.04), radius: 2, y: 2)
    }
    .overlay {
      RoundedRectangle(cornerRadius: radius)
        .strokeBorder(.primary.opacity(0.09), lineWidth: 1)
    }
  }
}

/// Stacked metadata matches the Stitch two-column cards and wraps long endpoints.
struct MacClientField: View {
  let title: String
  let value: String
  var monospaced = false

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(title).font(MacClientStyle.label).foregroundStyle(MacClientStyle.muted)
        .frame(minHeight: 14, alignment: .leading)
      Text(value)
        .font(monospaced ? MacClientStyle.mono : MacClientStyle.small)
        .frame(minHeight: 18, alignment: .leading)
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
      HStack(alignment: .firstTextBaseline, spacing: 24) {
        Text(title).foregroundStyle(.secondary).fixedSize()
        Spacer(minLength: 8)
        valueText.fixedSize().multilineTextAlignment(.trailing)
      }
      VStack(alignment: .leading, spacing: 5) {
        Text(title).foregroundStyle(.secondary)
        valueText.fixedSize(horizontal: false, vertical: true)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
    .font(.system(size: 13))
    .padding(.vertical, 4)
    .accessibilityElement(children: .combine)
  }

  private var valueText: some View {
    Text(value)
      .font(monospaced ? MacClientStyle.mono : .system(size: 13))
      .textSelection(.enabled)
  }
}

/// Explicit compact controls avoid OS-version-dependent pill sizing.
struct MacClientButtonStyle: ButtonStyle {
  enum Kind { case secondary, primary, outline }
  var kind: Kind = .secondary
  @Environment(\.isEnabled) private var isEnabled
  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .font(.system(size: 13, weight: kind == .outline ? .medium : .regular))
      .foregroundStyle(
        kind == .primary
          ? .white : kind == .outline ? MacClientStyle.accent : MacClientStyle.primary
      )
      .padding(.horizontal, kind == .outline ? 24 : 12)
      .padding(.vertical, kind == .outline ? 8 : 5)
      .background(
        kind == .primary ? MacClientStyle.action : MacClientStyle.card,
        in: RoundedRectangle(cornerRadius: 6)
      )
      .overlay {
        RoundedRectangle(cornerRadius: 6).strokeBorder(
          kind == .outline ? MacClientStyle.accent : .primary.opacity(0.12),
          lineWidth: kind == .outline ? 2 : 1)
      }
      .opacity(!isEnabled ? 0.4 : configuration.isPressed ? 0.7 : 1)
  }
}
