import Foundation

enum Wire {
    static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) << 8 | UInt16(b[i+1]) }
    static func put16(_ n: UInt16, _ b: inout [UInt8], _ i: Int) { b[i] = UInt8(n >> 8); b[i+1] = UInt8(n & 255) }
    static func checksum(_ b: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        for i in stride(from: 0, to: b.count, by: 2) { sum += UInt32(b[i]) << 8 | (i+1 < b.count ? UInt32(b[i+1]) : 0) }
        while sum > 65535 { sum = (sum & 65535) + (sum >> 16) }
        return ~UInt16(sum)
    }
}

struct DNSQuestion {
    let bytes: [UInt8]
    let name: String
    let type: UInt16
    let questionEnd: Int
    let maximumReply: Int
    let dnssecOK: Bool

    init?(_ data: Data) {
        let b = [UInt8](data)
        guard b.count >= 17, b.count <= 4096, b[2] & 0xFE == 0, b[3] & 0xC0 == 0,
              Wire.u16(b, 4) == 1, Wire.u16(b, 6) == 0, Wire.u16(b, 8) == 0 else { return nil }
        var i = 12, labels: [String] = []
        while i < b.count {
            let count = Int(b[i]); i += 1
            if count == 0 { break }
            guard count <= 63, i+count < b.count else { return nil }
            let label = b[i..<i+count]
            // Presentation escaping prevents labels containing dots becoming extra labels.
            labels.append(label.map { n in
                if (48...57).contains(n) || (65...90).contains(n) || (97...122).contains(n) || n == 45 || n == 95 { return String(UnicodeScalar(n)) }
                return String(format: "\\%03d", n)
            }.joined())
            i += count
            guard i-12 <= 254 else { return nil }
        }
        guard i <= b.count, b[i-1] == 0, i+4 <= b.count, Wire.u16(b, i+2) == 1 else { return nil }
        type = Wire.u16(b, i)
        guard type != 0, type < 249 || type > 255 else { return nil }
        questionEnd = i+4
        var limit = 512, dnssec = false
        let additional = Wire.u16(b, 10)
        if additional == 1 {
            let o = questionEnd
            guard b.count >= o+11, b[o] == 0, Wire.u16(b,o+1) == 41,
                  b[o+5] == 0, b[o+6] == 0, b[o+7] & 0x7F == 0, b[o+8] == 0,
                  Wire.u16(b,o+9) == 0, b.count == o+11 else { return nil }
            limit = max(512, min(1232, Int(Wire.u16(b,o+3)))); dnssec = b[o+7] & 0x80 != 0
        } else { guard additional == 0, b.count == questionEnd else { return nil } }
        // Checking Disabled cannot be honoured by this validating-only prototype.
        guard b[3] & 0x10 == 0 else { return nil }
        bytes = b; name = labels.joined(separator: ".") + "."; maximumReply = limit; dnssecOK = dnssec
    }

    func error(_ rcode: UInt8, truncated: Bool = false) -> Data {
        var b = Array(bytes.prefix(questionEnd))
        b[2] = 0x80 | (bytes[2] & 1) | (truncated ? 2 : 0)
        b[3] = 0x80 | rcode
        for i in 6..<12 { b[i] = 0 }
        return Data(b)
    }

    func response(_ wire: Data, secure: Bool, bogus: Bool, failed: Bool, tcp: Bool = false) -> Data {
        guard !failed, !bogus else { return error(2) }
        var b = [UInt8](wire)
        guard b.count >= questionEnd, Wire.u16(b,4) == 1 else { return error(2) }
        if b.count > (tcp ? 65535 : maximumReply) { return error(0, truncated: true) }
        // libunbound normally constructs an uncompressed question. Don't modify offsets unless verified.
        guard b[12..<questionEnd].elementsEqual(bytes[12..<questionEnd], by: { a,b in
            let lower: (UInt8) -> UInt8 = { (65...90).contains($0) ? $0+32 : $0 }
            return lower(a) == lower(b)
        }) else { return error(2) }
        b[0] = bytes[0]; b[1] = bytes[1]
        b.replaceSubrange(12..<questionEnd, with: bytes[12..<questionEnd])
        b[2] = (b[2] & 0xFE) | (bytes[2] & 1)
        b[3] &= ~UInt8(0x30)
        if secure && (dnssecOK || bytes[3] & 0x20 != 0) { b[3] |= 0x20 }
        return Data(b)
    }
}
