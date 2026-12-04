import AppKit
import CryptoKit
import Security
import SwiftUI

struct HushWireGeneratedKeyPair: Equatable, Sendable {
  let privateKey: String
  let publicKey: String
  var psk: String

  static func generate() -> HushWireGeneratedKeyPair {
    let secret = Curve25519.KeyAgreement.PrivateKey()
    return HushWireGeneratedKeyPair(
      privateKey: secret.rawRepresentation.base64EncodedString(),
      publicKey: secret.publicKey.rawRepresentation.base64EncodedString(),
      psk: generatePSK()
    )
  }

  static func generatePSK() -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    if status != errSecSuccess {
      let fallback = SymmetricKey(size: .bits256)
      return fallback.withUnsafeBytes { Data($0).base64EncodedString() }
    }
    return Data(bytes).base64EncodedString()
  }
}

struct HushWireKeyGeneratorSheet: View {
  @Environment(\.dismiss) private var dismiss
  @State private var keyPair = HushWireGeneratedKeyPair.generate()
  @State private var revealSecrets = false
  @State private var copiedField: String?

  var onCreateProfileWithKeys: ((HushWireGeneratedKeyPair) -> Void)?

  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      HStack(alignment: .center) {
        HStack(spacing: 10) {
          Image(systemName: "key.fill")
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(MacClientStyle.accent)
            .frame(width: 32, height: 32)
            .background(MacClientStyle.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
          VStack(alignment: .leading, spacing: 2) {
            Text("密钥生成器")
              .font(.system(size: 16, weight: .semibold))
            Text("生成标准 X25519 静态密钥对与 256-bit 预共享密钥")
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
        }
        Spacer()
        Button {
          revealSecrets.toggle()
        } label: {
          Label(revealSecrets ? "隐藏私钥" : "显示私钥", systemImage: revealSecrets ? "eye.slash" : "eye")
        }
        .controlSize(.small)
      }

      Divider()

      VStack(alignment: .leading, spacing: 12) {
        keyRow(
          id: "private",
          title: "私钥 (private_key)",
          hint: "填入本机 [interface] 的 private_key，切勿泄露",
          value: keyPair.privateKey,
          isSecret: true
        )
        keyRow(
          id: "public",
          title: "公钥 (public_key)",
          hint: "发给服务端，填入其 [[peer]] 的 public_key",
          value: keyPair.publicKey,
          isSecret: false
        )
        keyRow(
          id: "psk",
          title: "预共享密钥 (psk)",
          hint: "客户端与服务端 [[peer]] 填写相同的 psk",
          value: keyPair.psk,
          isSecret: true
        )
      }

      HStack(spacing: 10) {
        Button {
          keyPair = .generate()
          copiedField = nil
        } label: {
          Label("重新生成全部", systemImage: "arrow.clockwise")
        }

        Button {
          keyPair.psk = HushWireGeneratedKeyPair.generatePSK()
          copiedField = nil
        } label: {
          Label("仅换 PSK", systemImage: "shuffle")
        }

        Button {
          let snippet = """
            [[peer]]
            name = "mac-client"
            endpoint = "0.0.0.0:0"
            allowed_ips = ["10.77.0.2/32"]
            psk = "\(keyPair.psk)"
            public_key = "\(keyPair.publicKey)"
            """
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(snippet, forType: .string)
          copiedField = "server-snippet"
          Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.8))
            if copiedField == "server-snippet" { copiedField = nil }
          }
        } label: {
          Label(
            copiedField == "server-snippet" ? "已复制服务端片段" : "复制服务端 [[peer]]",
            systemImage: copiedField == "server-snippet" ? "checkmark" : "server.rack"
          )
        }

        Spacer()

        if let onCreateProfileWithKeys {
          Button {
            onCreateProfileWithKeys(keyPair)
            dismiss()
          } label: {
            Label("以此密钥新建配置", systemImage: "doc.badge.plus")
          }
          .buttonStyle(.borderedProminent)
        }

        Button("完成") { dismiss() }
          .keyboardShortcut(.cancelAction)
      }
      .padding(.top, 4)
    }
    .padding(20)
    .frame(width: 600)
  }

  private func keyRow(
    id: String,
    title: String,
    hint: String,
    value: String,
    isSecret: Bool
  ) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Text(title)
          .font(.system(size: 12, weight: .semibold))
        Spacer()
        Text(hint)
          .font(.system(size: 11))
          .foregroundStyle(.secondary)
      }
      HStack(spacing: 8) {
        Text(isSecret && !revealSecrets ? masked(value) : value)
          .font(MacClientStyle.mono)
          .lineLimit(1)
          .truncationMode(.middle)
          .textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.horizontal, 10)
          .padding(.vertical, 7)
          .background(MacClientStyle.dataBackground, in: RoundedRectangle(cornerRadius: 6))
          .overlay {
            RoundedRectangle(cornerRadius: 6)
              .strokeBorder(MacClientStyle.fieldBorder.opacity(0.6))
          }

        Button {
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(value, forType: .string)
          copiedField = id
          Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.8))
            if copiedField == id { copiedField = nil }
          }
        } label: {
          Label(
            copiedField == id ? "已复制" : "复制",
            systemImage: copiedField == id ? "checkmark" : "doc.on.doc"
          )
          .frame(minWidth: 62)
        }
        .controlSize(.small)
      }
    }
  }

  private func masked(_ value: String) -> String {
    guard value.count > 10 else { return "••••••••" }
    return "\(value.prefix(4))••••••••••••••••••••••••••••••••••••\(value.suffix(4))"
  }
}
