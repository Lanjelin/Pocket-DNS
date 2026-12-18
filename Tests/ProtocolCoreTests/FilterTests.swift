import XCTest
@testable import ProtocolCore

final class FilterTests: XCTestCase {
    func set(_ lists: [(String, String)]) throws -> FilterSet {
        let compiled = FilterCompiler.compile(lists.map { (name: $0.0, text: $0.1) })
        return try XCTUnwrap(FilterSet(data: compiled.data))
    }

    func testSyntaxVariants() {
        XCTAssertEqual(FilterParser.parse("||ads.example.com^"), .rules([FilterRule(action: .block, important: false, subdomains: true, pattern: "ads.example.com")]))
        XCTAssertEqual(FilterParser.parse("0.0.0.0 a.com b.com # c"), .rules([
            FilterRule(action: .block, important: false, subdomains: false, pattern: "a.com"),
            FilterRule(action: .block, important: false, subdomains: false, pattern: "b.com")]))
        XCTAssertEqual(FilterParser.parse("127.0.0.1 localhost"), .ignored)
        XCTAssertEqual(FilterParser.parse("plain.example.com"), .rules([FilterRule(action: .block, important: false, subdomains: false, pattern: "plain.example.com")]))
        XCTAssertEqual(FilterParser.parse("@@||ok.example.com^|"), .rules([FilterRule(action: .allow, important: false, subdomains: true, pattern: "ok.example.com")]))
        XCTAssertEqual(FilterParser.parse("|exact.example.com^"), .rules([FilterRule(action: .block, important: false, subdomains: false, pattern: "exact.example.com")]))
        XCTAssertEqual(FilterParser.parse("||x.com^$important"), .rules([FilterRule(action: .block, important: true, subdomains: true, pattern: "x.com")]))
        XCTAssertEqual(FilterParser.parse("||x.com^$badfilter"), .badfilter(FilterRule(action: .block, important: false, subdomains: true, pattern: "x.com")))
        for s in ["! comment", "# comment", "", "[Adblock Plus 2.0]"] { XCTAssertEqual(FilterParser.parse(s), .ignored, s) }
        for s in ["/ads[0-9]+/", "||x.com^$client=1.2.3.4", "||x.com^$dnsrewrite=1.2.3.4", "1.2.3.4 rewrite.com",
                  "||*^", "||1.2.3.4^", "||bad host^", "||ünicode.com^", "||a..b^"] {
            XCTAssertEqual(FilterParser.parse(s), .unsupported, s)
        }
    }

    func testMatchingAndPrecedence() throws {
        let f = try set([("Block", """
            ||ads.example.com^
            0.0.0.0 exact.example.com
            ||tracker.net^
            ||strong.net^$important
            ||ad-*.cdn.com^
            ||gone.com^
            """), ("Custom", """
            @@||safe.tracker.net^
            @@||strong.net^
            @@||really.strong.net^$important
            ||gone.com^$badfilter
            """)])
        XCTAssertEqual(f.decide("ads.example.com."), .block(list: "Block"))
        XCTAssertEqual(f.decide("X.Ads.Example.COM"), .block(list: "Block"))
        XCTAssertEqual(f.decide("example.com."), .pass)
        XCTAssertEqual(f.decide("exact.example.com."), .block(list: "Block"))
        XCTAssertEqual(f.decide("sub.exact.example.com."), .pass)
        XCTAssertEqual(f.decide("tracker.net."), .block(list: "Block"))
        XCTAssertEqual(f.decide("a.safe.tracker.net."), .allow(list: "Custom"))
        XCTAssertEqual(f.decide("strong.net."), .block(list: "Block"))           // $important beats @@
        XCTAssertEqual(f.decide("really.strong.net."), .allow(list: "Custom"))  // @@...$important beats $important
        XCTAssertEqual(f.decide("ad-123.cdn.com."), .block(list: "Block"))
        XCTAssertEqual(f.decide("x.ad-9.cdn.com."), .block(list: "Block"))
        XCTAssertEqual(f.decide("cdn.com."), .pass)
        XCTAssertEqual(f.decide("gone.com."), .pass)                             // disabled by $badfilter
        XCTAssertEqual(f.decide("nottracker.net."), .pass)
    }

    func testDuplicateKeepsFirstListAndStats() throws {
        let c = FilterCompiler.compile([(name: "A", text: "||d.com^\n/re/\n"), (name: "B", text: "||d.com^\n||e.com^$badfilter\n")])
        XCTAssertEqual(c.stats, [FilterListStats(rules: 1, unsupported: 1, badfilter: 0), FilterListStats(rules: 1, unsupported: 0, badfilter: 1)])
        let f = try XCTUnwrap(FilterSet(data: c.data))
        XCTAssertEqual(f.decide("d.com"), .block(list: "A")); XCTAssertEqual(f.entryCount, 1)
    }

    func testCorruptDataRejected() {
        let good = FilterCompiler.compile([(name: "A", text: "||d.com^\n||w*.com^\n")]).data
        XCTAssertNotNil(FilterSet(data: good))
        for n in 0..<good.count { XCTAssertNil(FilterSet(data: good.prefix(n)), "truncated \(n)") }
        XCTAssertNil(FilterSet(data: good + Data([0])))
        var bad = good; bad[0] = 0x58; XCTAssertNil(FilterSet(data: bad))
    }

    func testGlob() {
        func g(_ p: String, _ s: String) -> Bool { FilterSet.glob(Array(p.utf8), ArraySlice(Array(s.utf8))) }
        XCTAssertTrue(g("a*c", "abbbc")); XCTAssertTrue(g("*.x.com", "q.x.com")); XCTAssertTrue(g("a*", "a"))
        XCTAssertFalse(g("a*c", "abcd")); XCTAssertFalse(g("*.x.com", "x.com")); XCTAssertTrue(g("a*b*c", "aXbYbZc"))
    }

    func testBlockedResponses() throws {
        func q(_ type: UInt16) -> DNSQuestion? {
            var b: [UInt8] = [0xab,0xcd,1,0,0,1,0,0,0,0,0,0, 3]+Array("ads".utf8)+[3]+Array("com".utf8)+[0, UInt8(type>>8), UInt8(type&255), 0, 1]
            b[2] = 1; return DNSQuestion(Data(b))
        }
        let a = [UInt8](try XCTUnwrap(q(1)).blocked())
        XCTAssertEqual(Array(a[0...3]), [0xab,0xcd,0x81,0x80]); XCTAssertEqual(Wire.u16(a,6), 1)
        XCTAssertEqual(Array(a.suffix(6)), [0,4,0,0,0,0])
        let aaaa = [UInt8](try XCTUnwrap(q(28)).blocked())
        XCTAssertEqual(Wire.u16(aaaa,6), 1); XCTAssertEqual(Array(aaaa.suffix(18)), [0,16]+[UInt8](repeating:0,count:16))
        let https = [UInt8](try XCTUnwrap(q(65)).blocked())
        XCTAssertEqual(Wire.u16(https,6), 0); XCTAssertEqual(https[3] & 15, 0); XCTAssertEqual(https.count, 25)
    }

    /// Set FILTER_BENCH_DIR to a folder of real list files to measure compile size and lookup speed.
    func testRealListBenchmark() throws {
        guard let dir = ProcessInfo.processInfo.environment["FILTER_BENCH_DIR"] else { throw XCTSkip("FILTER_BENCH_DIR not set") }
        let files = try FileManager.default.contentsOfDirectory(atPath: dir).filter { $0.hasSuffix(".txt") }.sorted()
        let sources = try files.map { (name: $0, text: try String(contentsOfFile: dir + "/" + $0, encoding: .utf8)) }
        var start = Date()
        let c = FilterCompiler.compile(sources)
        let compileTime = Date().timeIntervalSince(start)
        let f = try XCTUnwrap(FilterSet(data: c.data))
        let names = ["www.google.com.", "doubleclick.net.", "a.b.c.d.example.org.", "ad.doubleclick.net.", "apple.com.", "x.y.z.googlesyndication.com."]
        start = Date(); var blocked = 0
        for i in 0..<100_000 { if case .block = f.decide(names[i % names.count]) { blocked += 1 } }
        let perLookup = Date().timeIntervalSince(start) / 100_000 * 1e6
        print("BENCH lists=\(files) stats=\(c.stats) entries=\(f.entryCount) bytes=\(c.data.count) compile=\(String(format: "%.2f", compileTime))s lookup=\(String(format: "%.2f", perLookup))µs blocked=\(blocked)")
        for n in names { print("BENCH \(n) -> \(f.decide(n))") }
    }
}
