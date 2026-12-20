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

/// What the tunnel should do with an incoming DNS message.
enum DNSIncoming {
    /// A query to resolve.
    case query(DNSQuestion)
    /// Answer immediately with this error, so the client doesn't wait for a timeout.
    case reply(Data, reason: String)
    /// Not a query we can answer (too short or a response): send nothing.
    case ignore(reason: String)
}

struct DNSQuestion {
    let bytes: [UInt8]
    let name: String
    let type: UInt16
    let questionEnd: Int
    let maximumReply: Int
    let dnssecOK: Bool
    let hasEDNS: Bool

    init?(_ data: Data) {
        guard case .query(let question) = Self.classify(data) else { return nil }
        self = question
    }

    private init(bytes: [UInt8], name: String, type: UInt16, questionEnd: Int,
                 maximumReply: Int, dnssecOK: Bool, hasEDNS: Bool) {
        self.bytes = bytes; self.name = name; self.type = type; self.questionEnd = questionEnd
        self.maximumReply = maximumReply; self.dnssecOK = dnssecOK; self.hasEDNS = hasEDNS
    }

    /// Every well-formed query gets an answer. Only messages too short to carry
    /// an ID, and responses, are ignored.
    static func classify(_ data: Data) -> DNSIncoming {
        let b = [UInt8](data)
        guard b.count >= 12 else { return .ignore(reason: "shortDNSHeader") }
        guard b[2] & 0x80 == 0 else { return .ignore(reason: "dnsResponseReceived") }
        // Header-only replies copy the ID, opcode and RD bit (RFC 1035 4.1.1).
        func headerOnly(_ rcode: UInt8, _ reason: String) -> DNSIncoming {
            .reply(Data(b[0..<2] + [0x80 | (b[2] & 0x79), 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0]), reason: reason)
        }
        guard b[2] & 0x78 == 0 else { return headerOnly(4, "unsupportedOpcode") }
        guard b.count <= 4096 else { return headerOnly(1, "oversizedQuery") }
        guard Wire.u16(b, 4) == 1, Wire.u16(b, 6) == 0, Wire.u16(b, 8) == 0, Wire.u16(b, 10) <= 1 else {
            return headerOnly(1, "malformedQueryCounts")
        }
        var i = 12, labels: [String] = []
        while i < b.count {
            let count = Int(b[i]); i += 1
            if count == 0 { break }
            guard count <= 63, i+count < b.count else { return headerOnly(1, "malformedQueryName") }
            let label = b[i..<i+count]
            // Presentation escaping prevents labels containing dots becoming extra labels.
            labels.append(label.map { n in
                if (48...57).contains(n) || (65...90).contains(n) || (97...122).contains(n) || n == 45 || n == 95 { return String(UnicodeScalar(n)) }
                return String(format: "\\%03d", n)
            }.joined())
            i += count
            guard i-12 <= 254 else { return headerOnly(1, "malformedQueryName") }
        }
        guard i <= b.count, b[i-1] == 0, i+4 <= b.count else { return headerOnly(1, "malformedQueryName") }
        let type = Wire.u16(b, i), qclass = Wire.u16(b, i+2)
        let questionEnd = i+4
        var limit = 512, dnssec = false, edns = false, version: UInt8 = 0
        if Wire.u16(b, 10) == 1 {
            let o = questionEnd
            guard b.count >= o+11, b[o] == 0, Wire.u16(b, o+1) == 41 else { return headerOnly(1, "unsupportedAdditionalRecord") }
            let end = o + 11 + Int(Wire.u16(b, o+9))
            guard end == b.count else { return headerOnly(1, "malformedEDNS") }
            // Options such as cookies, padding and client subnet are valid but
            // not used here; check their framing and otherwise ignore them.
            var option = o + 11
            while option < end {
                guard option + 4 <= end else { return headerOnly(1, "malformedEDNS") }
                option += 4 + Int(Wire.u16(b, option + 2))
            }
            guard option == end else { return headerOnly(1, "malformedEDNS") }
            edns = true; version = b[o+6]
            limit = max(512, min(1232, Int(Wire.u16(b, o+3)))); dnssec = b[o+7] & 0x80 != 0
        } else if b.count != questionEnd {
            return headerOnly(1, "trailingQueryBytes")
        }
        let q = DNSQuestion(bytes: b, name: labels.joined(separator: ".") + ".", type: type, questionEnd: questionEnd,
                            maximumReply: limit, dnssecOK: dnssec, hasEDNS: edns)
        // RFC 6891 6.1.3: unknown EDNS version gets BADVERS (16) with our version, 0.
        if version != 0 { return .reply(q.error(16), reason: "unsupportedEDNSVersion") }
        if qclass != 1 { return .reply(q.error(5), reason: "unsupportedQueryClass") }
        if type == 0 { return .reply(q.error(1), reason: "malformedQueryType") }
        // Zone transfers, TSIG/TKEY, MAILA/MAILB and ANY are not offered (RFC 8482 permits refusing ANY).
        if (249...255).contains(type) { return .reply(q.error(4), reason: "unsupportedQueryType") }
        // Checking Disabled is accepted, but answers are still validated: bogus data stays SERVFAIL.
        return .query(q)
    }

    /// A reply built here rather than by Unbound: errors and filter answers.
    /// Echoes RD and CD, and includes OPT when the client sent one.
    func synthesized(rcode: UInt16, truncated: Bool = false, answers: [[UInt8]] = []) -> Data {
        var b = Array(bytes.prefix(questionEnd))
        b[2] = 0x80 | (bytes[2] & 1) | (truncated ? 2 : 0)
        b[3] = 0x80 | (bytes[3] & 0x10) | UInt8(rcode & 15)
        for i in 6..<12 { b[i] = 0 }
        Wire.put16(UInt16(answers.count), &b, 6)
        for record in answers { b += record }
        if hasEDNS { appendOPT(to: &b, extendedCode: UInt8(rcode >> 4)) }
        return Data(b)
    }

    func error(_ rcode: UInt16, truncated: Bool = false) -> Data {
        synthesized(rcode: rcode, truncated: truncated)
    }

    private func appendOPT(to b: inout [UInt8], extendedCode: UInt8) {
        Wire.put16(Wire.u16(b, 10) + 1, &b, 10)
        b += [0, 0, 41, UInt8(maximumReply >> 8), UInt8(maximumReply & 255),
              extendedCode, 0, dnssecOK ? 0x80 : 0, 0, 0, 0]
    }

    func response(_ wire: Data, secure: Bool, bogus: Bool, failed: Bool, tcp: Bool = false) -> Data {
        guard !failed, !bogus else { return error(2) }
        var b = [UInt8](wire)
        guard b.count >= questionEnd, Wire.u16(b,4) == 1 else { return error(2) }
        // libunbound normally constructs an uncompressed question. Don't modify offsets unless verified.
        guard b[12..<questionEnd].elementsEqual(bytes[12..<questionEnd], by: { a,b in
            let lower: (UInt8) -> UInt8 = { (65...90).contains($0) ? $0+32 : $0 }
            return lower(a) == lower(b)
        }) else { return error(2) }
        b[0] = bytes[0]; b[1] = bytes[1]
        b.replaceSubrange(12..<questionEnd, with: bytes[12..<questionEnd])
        b[2] = (b[2] & 0xFE) | (bytes[2] & 1)
        b[3] = (b[3] & ~UInt8(0x30)) | (bytes[3] & 0x10)
        if secure && (dnssecOK || bytes[3] & 0x20 != 0) { b[3] |= 0x20 }
        guard let formatted = formatRecords(b) else { return error(2) }
        if formatted.count > (tcp ? 65535 : maximumReply) { return error(0, truncated: true) }
        return Data(formatted)
    }

    /// Re-encode names before removing records: copying compressed records at a
    /// new offset could leave pointers referring to the wrong names.
    private func formatRecords(_ b: [UInt8]) -> [UInt8]? {
        if !hasEDNS && (6..<12).allSatisfy({ b[$0] == 0 }) { return b }
        var out = Array(b.prefix(questionEnd)), cursor = questionEnd
        var names: [[UInt8]: Int] = [:]
        var questionCursor = 12
        _ = readName(b, at: &questionCursor, end: questionEnd)
        var label = 12
        while label < questionCursor - 1 {
            names[Array(b[label..<questionCursor])] = label
            label += Int(b[label]) + 1
        }
        var extendedCode: UInt8 = 0
        var seenOPT = false
        let unsolicited: Set<UInt16> = [24, 25, 30, 43, 46, 47, 48, 50, 51, 59, 60, 32768, 32769]
        for section in 0..<3 {
            let countOffset = 6 + section * 2
            var count: UInt16 = 0
            for _ in 0..<Wire.u16(b, countOffset) {
                guard let owner = readName(b, at: &cursor, end: b.count), cursor + 10 <= b.count else { return nil }
                let kind = Wire.u16(b, cursor)
                let start = cursor + 10, end = start + Int(Wire.u16(b, cursor + 8))
                guard end <= b.count else { return nil }
                defer { cursor = end }
                if kind == 41 {
                    guard section == 2, owner == [0], !seenOPT else { return nil }
                    seenOPT = true
                    extendedCode = b[cursor + 4]
                    continue
                }
                if !dnssecOK && unsolicited.contains(kind) && !(section == 0 && kind == type) {
                    continue
                }
                writeName(owner, to: &out, names: &names)
                out += b[cursor..<(cursor + 10)]
                let lengthField = out.count - 2, dataStart = out.count
                // Types whose RDATA Unbound's wire encoder can compress.
                let nameCount: Int
                switch kind {
                case 2, 3, 4, 5, 7, 8, 9, 12, 15: nameCount = 1
                case 6, 14: nameCount = 2
                default: nameCount = 0
                }
                var input = start
                if kind == 15 {
                    guard input + 2 <= end else { return nil }
                    out += b[input..<(input + 2)]
                    input += 2
                }
                for _ in 0..<nameCount {
                    guard let name = readName(b, at: &input, end: end) else { return nil }
                    writeName(name, to: &out, names: &names)
                }
                out += b[input..<end]
                guard let length = UInt16(exactly: out.count - dataStart) else { return nil }
                Wire.put16(length, &out, lengthField)
                count += 1
            }
            Wire.put16(count, &out, countOffset)
        }
        guard cursor == b.count, hasEDNS || extendedCode == 0 else { return nil }
        if hasEDNS {
            guard Wire.u16(out, 10) < UInt16.max else { return nil }
            appendOPT(to: &out, extendedCode: extendedCode)
        }
        return out
    }

    private func readName(_ b: [UInt8], at cursor: inout Int, end: Int) -> [UInt8]? {
        var pos = cursor, limit = end, jumped = false
        var name: [UInt8] = []
        for _ in 0..<256 {
            guard pos < limit else { return nil }
            let size = Int(b[pos])
            if size == 0 {
                if !jumped { cursor = pos + 1 }
                return name + [0]
            }
            if size & 0xc0 == 0xc0 {
                guard pos + 1 < limit else { return nil }
                let target = Int(Wire.u16(b, pos) & 0x3fff)
                guard target >= 12, target < pos else { return nil }
                if !jumped { cursor = pos + 2; jumped = true }
                limit = pos
                pos = target
                continue
            }
            guard size <= 63, pos + 1 + size <= limit, name.count + 1 + size < 255 else { return nil }
            name += b[pos..<(pos + 1 + size)]
            pos += 1 + size
        }
        return nil
    }

    private func writeName(_ name: [UInt8], to out: inout [UInt8], names: inout [[UInt8]: Int]) {
        var i = 0
        while name[i] != 0 {
            let suffix = Array(name[i...])
            if let offset = names[suffix] {
                out += [0xc0 | UInt8(offset >> 8), UInt8(offset & 255)]
                return
            }
            if out.count < 0x4000 { names[suffix] = out.count }
            let end = i + 1 + Int(name[i])
            out += name[i..<end]
            i = end
        }
        out.append(0)
    }
}

/// Bounded summary of the answer section of the actual outgoing DNS message.
struct DNSReplySummary {
    let code: String
    let outcome: String
    let records: [String]

    init(_ data: Data, question: DNSQuestion) {
        let b = [UInt8](data)
        guard b.count >= question.questionEnd else {
            code = "—"; outcome = "Malformed reply"; records = []; return
        }
        let rcode = Int(b[3] & 15)
        code = [0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"][rcode] ?? "RCODE \(rcode)"
        let count = Int(Wire.u16(b, 6))
        var offset = question.questionEnd
        var items: [String] = []
        var matching = 0
        for _ in 0..<count {
            guard Self.name(b, &offset) != nil, offset + 10 <= b.count else { break }
            let kind = Wire.u16(b, offset)
            let length = Int(Wire.u16(b, offset + 8))
            offset += 10
            let end = offset + length
            guard end <= b.count else { break }
            if kind == question.type { matching += 1 }
            if items.count < 16 {
                switch (kind, length) {
                case (1, 4):
                    items.append("A " + b[offset..<end].map { String($0) }.joined(separator: "."))
                case (28, 16):
                    let groups = stride(from: offset, to: end, by: 2).map { String(Wire.u16(b, $0), radix: 16) }
                    items.append("AAAA " + groups.joined(separator: ":"))
                case (5, _):
                    var cursor = offset
                    if let target = Self.name(b, &cursor), cursor == end { items.append("CNAME " + target) }
                default: break
                }
            }
            offset = end
        }
        records = items
        outcome = b[2] & 2 != 0 ? "Truncated" : rcode != 0 ? code : matching == 0 ? "No records" : "Answered"
    }

    private static func name(_ b: [UInt8], _ offset: inout Int) -> String? {
        var cursor = offset
        var jumped = false
        var labels: [String] = []
        var length = 0
        for _ in 0..<128 {
            guard cursor < b.count else { return nil }
            let n = Int(b[cursor])
            if n == 0 {
                if !jumped { offset = cursor + 1 }
                return labels.joined(separator: ".") + "."
            }
            if n & 0xc0 == 0xc0 {
                guard cursor + 1 < b.count else { return nil }
                let target = Int(Wire.u16(b, cursor) & 0x3fff)
                guard target < cursor else { return nil }
                if !jumped { offset = cursor + 2 }
                jumped = true
                cursor = target
                continue
            }
            length += n + 1
            guard n <= 63, length < 255, cursor + 1 + n <= b.count else { return nil }
            labels.append(b[(cursor + 1)..<(cursor + 1 + n)].map {
                if (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95 {
                    return String(UnicodeScalar($0))
                }
                return String(format: "\\%03d", $0)
            }.joined())
            cursor += 1 + n
        }
        return nil
    }
}
