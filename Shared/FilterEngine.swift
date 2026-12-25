import Foundation

// DNS filter engine: AdGuard Home / Pi-hole list syntax -> compact binary -> lookup.
// The app compiles; the tunnel extension memory-maps the result and only looks up.

enum FilterHash {
    /// FNV-1a 64 over lowercase ASCII bytes. Collisions only affect the colliding name.
    static func of<S: Sequence>(_ bytes: S) -> UInt64 where S.Element == UInt8 {
        var h: UInt64 = 0xcbf29ce484222325
        for b in bytes { h ^= UInt64(b); h = h &* 0x100000001b3 }
        return h
    }
}

struct FilterRule: Hashable {
    enum Action: UInt8 { case block = 0, allow = 1 }
    var action: Action
    var important: Bool
    var subdomains: Bool
    /// Lowercase, without trailing dot; may contain `*` wildcards.
    var pattern: String
    /// Precedence: 0 important allow, 1 important block, 2 allow, 3 block (AdGuard Home order).
    var tier: Int { important ? (action == .allow ? 0 : 1) : (action == .allow ? 2 : 3) }
    var isWildcard: Bool { pattern.contains("*") }
}

enum FilterLine: Equatable {
    case rules([FilterRule]), badfilter(FilterRule), ignored, unsupported
}

enum FilterParser {
    static let nullAddresses: Set<String> = ["0.0.0.0", "127.0.0.1", "::", "::1", "::0", "0:0:0:0:0:0:0:0", "0"]
    static let hostsSkip: Set<String> = ["localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"]

    static func parse<S: StringProtocol>(_ raw: S) -> FilterLine {
        var line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.isEmpty || line.hasPrefix("!") || line.hasPrefix("#") || line.hasPrefix("[") { return .ignored }
        // /etc/hosts syntax: null address followed by exact names. Other addresses are rewrites (unsupported).
        if line.contains(where: { $0 == " " || $0 == "\t" }), !line.hasPrefix("|"), !line.hasPrefix("@@") {
            if let hash = line.firstIndex(of: "#") { line = String(line[..<hash]) }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard tokens.count >= 2, nullAddresses.contains(String(tokens[0])) else { return .unsupported }
            var out: [FilterRule] = []
            for token in tokens.dropFirst() {
                let name = token.lowercased()
                if hostsSkip.contains(name) { continue }
                guard let n = normalize(name, wildcard: false) else { return .unsupported }
                out.append(FilterRule(action: .block, important: false, subdomains: false, pattern: n))
            }
            return out.isEmpty ? .ignored : .rules(out)
        }
        var allow = false, important = false, badfilter = false
        if line.hasPrefix("@@") { allow = true; line.removeFirst(2) }
        if line.hasPrefix("/") { return .unsupported } // regular expressions
        if let dollar = line.lastIndex(of: "$") {
            for m in line[line.index(after: dollar)...].split(separator: ",") {
                switch m {
                case "important": important = true
                case "badfilter": badfilter = true
                default: return .unsupported // $client, $dnstype, $dnsrewrite, $denyallow, ...
                }
            }
            line = String(line[..<dollar])
        }
        var subdomains: Bool? = nil
        if line.hasPrefix("||") { subdomains = true; line.removeFirst(2) }
        else if line.hasPrefix("|") { subdomains = false; line.removeFirst() }
        if line.hasSuffix("|") { line.removeLast() }
        var caret = false
        if line.hasSuffix("^") { line.removeLast(); caret = true }
        // Plain `example.org` is exact (Pi-hole/AdGuard Home); `example.org^` behaves as a suffix rule.
        let sub = subdomains ?? caret
        guard let n = normalize(line.lowercased(), wildcard: true), !isIPv4(n) else { return .unsupported }
        let rule = FilterRule(action: allow ? .allow : .block, important: important, subdomains: sub, pattern: n)
        return badfilter ? .badfilter(rule) : .rules([rule])
    }

    static func normalize(_ s: String, wildcard: Bool) -> String? {
        var s = s
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.utf8.count <= 253, s != "*", !s.hasPrefix("."), !s.contains("..") else { return nil }
        for b in s.utf8 {
            let ok = (97...122).contains(b) || (48...57).contains(b) || b == 45 || b == 95 || b == 46 || (wildcard && b == 42)
            if !ok { return nil }
        }
        return s
    }

    static func isIPv4(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { UInt8($0) != nil }
    }
}

struct FilterListStats: Codable, Equatable {
    var rules = 0, unsupported = 0, badfilter = 0
}

/// Binary layout (little-endian): "PRF1", u32 version, u32 lists, per list (u16 len, utf8 name),
/// 8 × u32 table counts, pad8, per table (count × u64 sorted hashes, count × u16 list index, pad8),
/// u32 wildcard count, per wildcard (u8 tier<<1|subdomains, u16 list, u16 len, bytes).
/// Tables: index tier*2 + (subdomains ? 1 : 0).
enum FilterCompiler {
    static let magic: [UInt8] = Array("PRF1".utf8)
    static let version: UInt32 = 1

    static func compile(_ sources: [(name: String, text: String)]) -> (data: Data, stats: [FilterListStats]) {
        precondition(sources.count < Int(UInt16.max))
        var tables = Array(repeating: [(UInt64, UInt16)](), count: 8)
        var wildcards: [FilterRule: UInt16] = [:]
        var disabled = Set<FilterRule>()
        var stats = Array(repeating: FilterListStats(), count: sources.count)
        var parsed: [(FilterRule, UInt16)] = []
        for (index, source) in sources.enumerated() {
            let id = UInt16(index)
            source.text.enumerateLines { line, _ in
                switch FilterParser.parse(line) {
                case .rules(let rules): stats[index].rules += rules.count; for r in rules { parsed.append((r, id)) }
                case .badfilter(let r): stats[index].badfilter += 1; disabled.insert(r)
                case .unsupported: stats[index].unsupported += 1
                case .ignored: break
                }
            }
        }
        for (rule, id) in parsed where !disabled.contains(rule) {
            if rule.isWildcard { if wildcards[rule] == nil { wildcards[rule] = id }; continue }
            tables[rule.tier * 2 + (rule.subdomains ? 1 : 0)].append((FilterHash.of(rule.pattern.utf8), id))
        }
        parsed.removeAll()
        var out = Data(magic)
        func u16(_ v: UInt16) { withUnsafeBytes(of: v.littleEndian) { out.append(contentsOf: $0) } }
        func u32(_ v: UInt32) { withUnsafeBytes(of: v.littleEndian) { out.append(contentsOf: $0) } }
        func pad() { while out.count % 8 != 0 { out.append(0) } }
        u32(version); u32(UInt32(sources.count))
        for s in sources { let n = Array(s.name.utf8.prefix(512)); u16(UInt16(n.count)); out.append(contentsOf: n) }
        for t in tables.indices {
            // Sort by hash then list index; keep the first list that contributed each entry.
            tables[t].sort { $0.0 != $1.0 ? $0.0 < $1.0 : $0.1 < $1.1 }
            var unique: [(UInt64, UInt16)] = []; unique.reserveCapacity(tables[t].count)
            for e in tables[t] where unique.last?.0 != e.0 { unique.append(e) }
            tables[t] = unique
            u32(UInt32(unique.count))
        }
        pad()
        for t in tables {
            for e in t { withUnsafeBytes(of: e.0.littleEndian) { out.append(contentsOf: $0) } }
            for e in t { u16(e.1) }
            pad()
        }
        let wild = wildcards.sorted { ($0.key.tier, $0.key.pattern, $0.key.subdomains ? 1 : 0) < ($1.key.tier, $1.key.pattern, $1.key.subdomains ? 1 : 0) }
        u32(UInt32(wild.count))
        for (rule, id) in wild {
            out.append(UInt8(rule.tier << 1 | (rule.subdomains ? 1 : 0))); u16(id)
            let p = Array(rule.pattern.utf8); u16(UInt16(p.count)); out.append(contentsOf: p)
        }
        return (out, stats)
    }
}

final class FilterSet: @unchecked Sendable {
    enum Decision: Equatable { case pass, block(list: String), allow(list: String) }
    private struct Table { let hashes: Int, lists: Int, count: Int }
    private struct Wildcard { let tier: Int, subdomains: Bool, list: Int, pattern: [UInt8] }

    private let data: Data
    private let tables: [Table]
    // Index complete literal labels after the last star. Preserve compiler
    // order across suffixes so attribution is identical to a linear scan.
    private let wildcards: [[Wildcard]]
    private let suffixIndex: [[UInt64: [Int]]]
    let lists: [String]
    var entryCount: Int { tables.reduce(0) { $0 + $1.count } + wildcards.reduce(0) { $0 + $1.count } }

    /// Validates the whole layout before use; returns nil for truncated or corrupt data.
    init?(data: Data) {
        let d = [UInt8](data.prefix(4))
        guard d == FilterCompiler.magic else { return nil }
        var o = 4
        func u16() -> Int? { guard o + 2 <= data.count else { return nil }; defer { o += 2 }
            return data.withUnsafeBytes { Int(UInt16(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt16.self))) } }
        func u32() -> Int? { guard o + 4 <= data.count else { return nil }; defer { o += 4 }
            return data.withUnsafeBytes { Int(UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self))) } }
        guard u32() == Int(FilterCompiler.version), let listCount = u32(), listCount < 65535 else { return nil }
        var names: [String] = []
        for _ in 0..<listCount {
            guard let n = u16(), o + n <= data.count else { return nil }
            names.append(String(decoding: data[data.startIndex + o ..< data.startIndex + o + n], as: UTF8.self)); o += n
        }
        var counts: [Int] = []
        for _ in 0..<8 { guard let c = u32() else { return nil }; counts.append(c) }
        o = (o + 7) & ~7
        var t: [Table] = []
        for c in counts {
            let h = o; o += c * 8; let l = o; o += c * 2; o = (o + 7) & ~7
            guard o <= data.count else { return nil }
            t.append(Table(hashes: h, lists: l, count: c))
        }
        guard let wc = u32() else { return nil }
        var w = Array(repeating: [Wildcard](), count: 4)
        for _ in 0..<wc {
            guard o + 1 <= data.count else { return nil }
            let flags = Int(data[data.startIndex + o]); o += 1
            guard let list = u16(), let n = u16(), o + n <= data.count, flags >> 1 < 4, list < listCount else { return nil }
            w[flags >> 1].append(Wildcard(tier: flags >> 1, subdomains: flags & 1 == 1, list: list,
                                          pattern: [UInt8](data[data.startIndex + o ..< data.startIndex + o + n]))); o += n
        }
        guard o == data.count else { return nil }
        suffixIndex = w.map { rules in
            var index: [UInt64: [Int]] = [:]
            for (i, rule) in rules.enumerated() {
                var key: UInt64 = 0
                if let star = rule.pattern.lastIndex(of: 42),
                   let dot = rule.pattern[star...].firstIndex(of: 46) {
                    key = FilterHash.of(rule.pattern[(dot + 1)...])
                }
                index[key, default: []].append(i)
            }
            return index
        }
        self.data = data; tables = t; wildcards = w; lists = names
        // Reject list indices outside the header so lookups cannot trap.
        for table in t where table.count > 0 {
            let bad = data.withUnsafeBytes { raw in
                (0..<table.count).contains { Int(UInt16(littleEndian: raw.loadUnaligned(fromByteOffset: table.lists + $0 * 2, as: UInt16.self))) >= listCount }
            }
            if bad { return nil }
        }
    }

    convenience init?(contentsOf url: URL) {
        guard let d = try? Data(contentsOf: url, options: .alwaysMapped) else { return nil }
        self.init(data: d)
    }

    private func find(_ table: Table, _ hash: UInt64, _ raw: UnsafeRawBufferPointer) -> Int? {
        var lo = 0, hi = table.count
        while lo < hi {
            let mid = (lo + hi) / 2
            let v = UInt64(littleEndian: raw.loadUnaligned(fromByteOffset: table.hashes + mid * 8, as: UInt64.self))
            if v == hash { return Int(UInt16(littleEndian: raw.loadUnaligned(fromByteOffset: table.lists + mid * 2, as: UInt16.self))) }
            if v < hash { lo = mid + 1 } else { hi = mid }
        }
        return nil
    }

    /// `name` in presentation form, any case, with or without trailing dot.
    func decide(_ name: String, explain: ((String) -> Void)? = nil) -> Decision {
        var b = Array(name.utf8)
        if b.last == 46 { b.removeLast() }
        for i in b.indices where (65...90).contains(b[i]) { b[i] += 32 }
        guard !b.isEmpty else { return .pass }
        var starts = [0]
        for i in b.indices where b[i] == 46 && i + 1 < b.count { starts.append(i + 1) }
        let full = FilterHash.of(b)
        let suffixes = starts.map { FilterHash.of(b[$0...]) }
        return data.withUnsafeBytes { raw -> Decision in
            for tier in 0..<4 {
                var hit = find(tables[tier * 2], full, raw)
                if hit != nil { explain?("Exact: " + String(decoding: b, as: UTF8.self)) }
                if hit == nil {
                    for i in suffixes.indices {
                        if let l = find(tables[tier * 2 + 1], suffixes[i], raw) {
                            hit = l
                            explain?("Domain and subdomains: " + String(decoding: b[starts[i]...], as: UTF8.self))
                            break
                        }
                    }
                }
                if hit == nil && !wildcards[tier].isEmpty {
                    var first = wildcards[tier].count
                    for key in suffixes + [0] {
                        guard let indices = suffixIndex[tier][key] else { continue }
                        for i in indices {
                            if i >= first { break }
                            let w = wildcards[tier][i]
                            let candidates = w.subdomains ? starts : [0]
                            if candidates.contains(where: { FilterSet.glob(w.pattern, b[$0...]) }) {
                                first = i
                                hit = w.list
                                break
                            }
                        }
                    }
                    if hit != nil { explain?("Wildcard: " + String(decoding: wildcards[tier][first].pattern, as: UTF8.self)) }
                }
                if let l = hit { return tier % 2 == 0 ? .allow(list: lists[l]) : .block(list: lists[l]) }
            }
            return .pass
        }
    }

    static func glob(_ p: [UInt8], _ s: ArraySlice<UInt8>) -> Bool {
        var pi = 0, si = s.startIndex, star = -1, mark = s.startIndex
        while si < s.endIndex {
            if pi < p.count && p[pi] == s[si] { pi += 1; si += 1 }
            else if pi < p.count && p[pi] == 42 { star = pi; mark = si; pi += 1 }
            else if star >= 0 { pi = star + 1; mark += 1; si = mark }
            else { return false }
        }
        while pi < p.count && p[pi] == 42 { pi += 1 }
        return pi == p.count
    }
}

extension DNSQuestion {
    /// Blocked answer, AdGuard Home default style: 0.0.0.0 / :: for A / AAAA, NODATA otherwise.
    func blocked() -> Data {
        let rdata: [UInt8]? = type == 1 ? [0, 0, 0, 0] : type == 28 ? [UInt8](repeating: 0, count: 16) : nil
        var answers: [[UInt8]] = []
        if let rdata {
            let header: [UInt8] = [0xC0, 0x0C, UInt8(type >> 8), UInt8(type & 255), 0, 1, 0, 0, 0, 10, 0, UInt8(rdata.count)]
            answers.append(header + rdata)
        }
        return synthesized(rcode: 0, answers: answers)
    }
}
