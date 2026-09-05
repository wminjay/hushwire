import AppKit
import Foundation

// Deterministic platform packaging, using the iOS artwork as the single source.
// Usage: xcrun swift generate-app-icon.swift <source.png> <destination.icns>
guard CommandLine.arguments.count == 3 else {
  fatalError("Expected source PNG and destination ICNS paths")
}
let sourceURL = URL(fileURLWithPath: CommandLine.arguments[1])
let destinationURL = URL(fileURLWithPath: CommandLine.arguments[2])
guard let source = NSImage(contentsOf: sourceURL) else {
  fatalError("Cannot load iOS app icon")
}
let files = FileManager.default
let temporaryURL = files.temporaryDirectory.appendingPathComponent(
  "hushwire-icon-\(UUID().uuidString)")
let iconsetURL = temporaryURL.appendingPathComponent("AppIcon.iconset")
try files.createDirectory(at: iconsetURL, withIntermediateDirectories: true)
defer { try? files.removeItem(at: temporaryURL) }

for points in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let pixels = points * scale
    let size = CGFloat(pixels)
    guard
      let bitmap = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
      ), let context = NSGraphicsContext(bitmapImageRep: bitmap)
    else {
      fatalError("Cannot create icon bitmap")
    }
    bitmap.size = NSSize(width: size, height: size)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = context
    context.imageInterpolation = .high
    let bounds = NSRect(x: 0, y: 0, width: size, height: size)
    NSColor.clear.setFill()
    bounds.fill(using: .copy)
    let artwork = bounds.insetBy(dx: size * 0.10, dy: size * 0.10)
    let silhouette = NSBezierPath(
      roundedRect: artwork, xRadius: size * 0.18, yRadius: size * 0.18)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.20)
    shadow.shadowBlurRadius = size * 0.018
    shadow.shadowOffset = NSSize(width: 0, height: -size * 0.012)
    shadow.set()
    NSColor.white.setFill()
    silhouette.fill()
    NSGraphicsContext.restoreGraphicsState()
    silhouette.addClip()
    source.draw(in: artwork, from: .zero, operation: .sourceOver, fraction: 1)
    NSGraphicsContext.restoreGraphicsState()
    let suffix = scale == 2 ? "@2x" : ""
    let output = iconsetURL.appendingPathComponent("icon_\(points)x\(points)\(suffix).png")
    guard let png = bitmap.representation(using: .png, properties: [:]) else {
      fatalError("Cannot encode icon bitmap")
    }
    try png.write(to: output)
  }
}
try files.createDirectory(
  at: destinationURL.deletingLastPathComponent(), withIntermediateDirectories: true)
let generatedURL = temporaryURL.appendingPathComponent("AppIcon.icns")
let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", "-o", generatedURL.path, iconsetURL.path]
try iconutil.run()
iconutil.waitUntilExit()
guard iconutil.terminationStatus == 0 else { fatalError("iconutil failed") }
let generated = try Data(contentsOf: generatedURL)
if (try? Data(contentsOf: destinationURL)) != generated {
  try generated.write(to: destinationURL, options: .atomic)
}
print("Packaged macOS app icon from iOS artwork: \(destinationURL.path)")
