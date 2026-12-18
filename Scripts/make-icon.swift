// Original geometric Pocket Unbound icon. No third-party artwork.
import AppKit
let image = NSImage(size: NSSize(width: 1024, height: 1024))
image.lockFocus()
NSColor(srgbRed: 0.035, green: 0.075, blue: 0.14, alpha: 1).setFill()
NSBezierPath(rect: NSRect(x: 0, y: 0, width: 1024, height: 1024)).fill()
let pocket = NSBezierPath()
pocket.move(to: NSPoint(x: 260, y: 740))
pocket.line(to: NSPoint(x: 260, y: 440))
pocket.curve(to: NSPoint(x: 512, y: 245), controlPoint1: NSPoint(x: 260, y: 320), controlPoint2: NSPoint(x: 420, y: 265))
pocket.curve(to: NSPoint(x: 764, y: 440), controlPoint1: NSPoint(x: 604, y: 265), controlPoint2: NSPoint(x: 764, y: 320))
pocket.line(to: NSPoint(x: 764, y: 740))
pocket.lineWidth = 86
pocket.lineCapStyle = .round
pocket.lineJoinStyle = .round
NSColor(srgbRed: 0.17, green: 0.84, blue: 0.73, alpha: 1).setStroke()
pocket.stroke()
let link = NSBezierPath()
link.move(to: NSPoint(x: 405, y: 610)); link.line(to: NSPoint(x: 619, y: 610))
link.lineWidth = 28; link.lineCapStyle = .round
NSColor.white.setStroke(); NSColor.white.setFill(); link.stroke()
for x in [405, 619] {
    NSBezierPath(ovalIn: NSRect(x: x-35, y: 575, width: 70, height: 70)).fill()
}
image.unlockFocus()
let rep = NSBitmapImageRep(data: image.tiffRepresentation!)!
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
