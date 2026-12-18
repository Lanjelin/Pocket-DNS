// Original Pocket DNS artwork. Regenerate on macOS: swift Scripts/make-icon.swift OUTPUT.png
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let space = CGColorSpace(name: CGColorSpace.sRGB)!
let ctx = CGContext(data: nil, width: 1024, height: 1024, bitsPerComponent: 8,
                    bytesPerRow: 0, space: space,
                    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat) -> CGColor {
    CGColor(srgbRed: r, green: g, blue: b, alpha: 1)
}
let mint = color(0.53, 0.96, 0.79)
let cream = color(0.95, 0.99, 0.96)
let backdrop = CGGradient(colorsSpace: space,
                         colors: [color(0.08, 0.33, 0.30), color(0.04, 0.12, 0.17)] as CFArray,
                         locations: [0, 1])!
ctx.drawLinearGradient(backdrop, start: CGPoint(x: 0, y: 1024), end: CGPoint(x: 1024, y: 0),
                       options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
ctx.setLineCap(.round)
ctx.setLineJoin(.round)

func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x, y: y) }
ctx.setStrokeColor(mint)
ctx.setLineWidth(55)
ctx.move(to: point(270, 704))
ctx.addLine(to: point(270, 444))
ctx.addQuadCurve(to: point(325, 366), control: point(270, 391))
ctx.addLine(to: point(475, 284))
ctx.addQuadCurve(to: point(549, 284), control: point(512, 264))
ctx.addLine(to: point(699, 366))
ctx.addQuadCurve(to: point(754, 444), control: point(754, 391))
ctx.addLine(to: point(754, 704))
ctx.strokePath()

ctx.setStrokeColor(cream)
ctx.setLineWidth(26)
ctx.move(to: point(416, 655))
ctx.addLine(to: point(512, 557))
ctx.addLine(to: point(608, 655))
ctx.move(to: point(512, 557))
ctx.addLine(to: point(512, 443))
ctx.strokePath()
for (x, y) in [(416.0, 655.0), (608.0, 655.0), (512.0, 443.0)] {
    ctx.setFillColor(x == 512 ? mint : cream)
    ctx.fillEllipse(in: CGRect(x: x - 33, y: y - 33, width: 66, height: 66))
}

let output = URL(fileURLWithPath: CommandLine.arguments[1])
let writer = CGImageDestinationCreateWithURL(output as CFURL, UTType.png.identifier as CFString, 1, nil)!
CGImageDestinationAddImage(writer, ctx.makeImage()!, nil)
precondition(CGImageDestinationFinalize(writer), "Could not write Pocket DNS icon")
