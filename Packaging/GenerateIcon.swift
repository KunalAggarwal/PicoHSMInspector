import AppKit

let size = 1024
let image = NSImage(size: NSSize(width: size, height: size), flipped: true) { rect in
    let background = NSBezierPath(roundedRect: rect.insetBy(dx: 72, dy: 72), xRadius: 194, yRadius: 194)
    let blue = NSColor(srgbRed: 0.15, green: 0.43, blue: 0.88, alpha: 1)
    let navy = NSColor(srgbRed: 0.03, green: 0.11, blue: 0.25, alpha: 1)
    NSGradient(starting: blue, ending: navy)?.draw(in: background, angle: 62)

    let frame = NSBezierPath(
        roundedRect: NSRect(x: 221, y: 221, width: 582, height: 582), xRadius: 111, yRadius: 111
    )
    NSColor.white.withAlphaComponent(0.25).setStroke()
    frame.lineWidth = 12
    frame.stroke()

    let symbol = NSImage(systemSymbolName: "key.horizontal.fill", accessibilityDescription: nil)!
        .withSymbolConfiguration(.init(pointSize: 330, weight: .medium))!
    let tinted = NSImage(size: symbol.size, flipped: false) { target in
        symbol.draw(in: target)
        NSColor.white.setFill()
        target.fill(using: .sourceIn)
        return true
    }
    let keyRect = NSRect(
        x: rect.midX - tinted.size.width / 2,
        y: rect.midY - tinted.size.height / 2,
        width: tinted.size.width,
        height: tinted.size.height
    )
    tinted.draw(in: keyRect)
    return true
}

let bitmap = NSBitmapImageRep(data: image.tiffRepresentation!)!
let png = bitmap.representation(using: .png, properties: [:])!
try png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
