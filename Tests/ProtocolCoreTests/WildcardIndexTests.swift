import XCTest
@testable import ProtocolCore

final class WildcardIndexTests: XCTestCase {
    func testSuffixAndUnindexedFallback() throws {
        let compiled = FilterCompiler.compile([("Block", "||ad-*.example.org^\n||tracker.*^"), ("Block", "@@||ad-safe*.example.org^")])
        let set = try XCTUnwrap(FilterSet(data: compiled.data))
        XCTAssertEqual(set.decide("x.ad-123.example.org."), .block(list: "Block"))
        XCTAssertEqual(set.decide("ad-safe2.example.org."), .allow(list: "Block"))
        XCTAssertEqual(set.decide("tracker.net."), .block(list: "Block"))
        XCTAssertEqual(set.decide("ad-123.example.net."), .pass)
    }
}

extension WildcardIndexTests {
    func testExplainWinningRule() throws {
        let input = FilterCompiler.compile([("Local", "||example.org^\n@@||safe*.example.org^\nexact.test")])
        let set = try XCTUnwrap(FilterSet(data: input.data))
        var rule = ""
        XCTAssertEqual(set.decide("SAFE1.example.org.") { rule = $0 }, .allow(list: "Local"))
        XCTAssertEqual(rule, "Wildcard: safe*.example.org")
        XCTAssertEqual(set.decide("sub.example.org") { rule = $0 }, .block(list: "Local"))
        XCTAssertEqual(rule, "Domain and subdomains: example.org")
        XCTAssertEqual(set.decide("exact.test") { rule = $0 }, .block(list: "Local"))
        XCTAssertEqual(rule, "Exact: exact.test")
    }
}
