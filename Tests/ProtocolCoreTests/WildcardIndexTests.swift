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
