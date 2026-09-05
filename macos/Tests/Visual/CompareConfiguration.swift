import AppKit

// Normalize the exported Stitch scene and the native 2x screenshot to the same
// 1020 × 780 window size. This only makes a QA contact sheet; app assets are untouched.
let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let reference = NSImage(
  contentsOf: root.appendingPathComponent("macos/docs/stitch/configuration-original.png"))!
reference.size = NSSize(width: 2560, height: 2048)
let native = NSImage(
  contentsOf: root.appendingPathComponent("dist/ui-snapshots/configuration.png"))!
let width = 2112
let height = 844
let bitmap = NSBitmapImageRep(
  bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height,
  bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
  colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
NSGraphicsContext.current?.imageInterpolation = .high
NSColor(calibratedWhite: 0.92, alpha: 1).setFill()
NSRect(x: 0, y: 0, width: width, height: height).fill()
reference.draw(
  in: NSRect(x: 24, y: 24, width: 1020, height: 780),
  from: NSRect(x: 260, y: 244, width: 2040, height: 1560),
  operation: .sourceOver, fraction: 1)
native.draw(in: NSRect(x: 1068, y: 24, width: 1020, height: 780))
let attributes: [NSAttributedString.Key: Any] = [
  .font: NSFont.systemFont(ofSize: 15, weight: .semibold), .foregroundColor: NSColor.black,
]
("Stitch reference" as NSString).draw(at: NSPoint(x: 24, y: 818), withAttributes: attributes)
("Native SwiftUI · offline sample data" as NSString).draw(
  at: NSPoint(x: 1068, y: 818), withAttributes: attributes)
NSGraphicsContext.restoreGraphicsState()
let directory = root.appendingPathComponent("macos/docs/stitch/validation")
try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
try bitmap.representation(using: .png, properties: [:])!.write(
  to: directory.appendingPathComponent("configuration-comparison.png"))
