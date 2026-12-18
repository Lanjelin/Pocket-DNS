import XCTest
@testable import ProtocolCore
final class EgressPolicyTests: XCTestCase {
    func testOfflineOverridesCapabilities() {
        for a in [false,true] { for b in [false,true] {
            XCTAssertEqual(EgressPolicy.select(satisfied:false, ipv4:a, ipv6:b), .offline)
        }}
    }
    func testCapabilityMatrix() {
        XCTAssertEqual(EgressPolicy.select(satisfied:true, ipv4:false, ipv6:false), .offline)
        XCTAssertEqual(EgressPolicy.select(satisfied:true, ipv4:true, ipv6:false), .ipv4)
        XCTAssertEqual(EgressPolicy.select(satisfied:true, ipv4:true, ipv6:true), .dualStack)
        XCTAssertEqual(EgressPolicy.select(satisfied:true, ipv4:false, ipv6:true), .ipv6(nat64Prefix:nil))
    }
    func testNAT64OnlyOnIPv6OnlyPaths() {
        let prefix = "64:ff9b::/96"
        XCTAssertNil(EgressPolicy.select(satisfied:true, ipv4:true, ipv6:true, nat64Prefix:prefix).nat64Prefix)
        let p = EgressPolicy.select(satisfied:true, ipv4:false, ipv6:true, nat64Prefix:prefix)
        XCTAssertEqual(p.nat64Prefix,prefix); XCTAssertFalse(p.ipv4); XCTAssertTrue(p.ipv6)
    }
    func testNoAssumedPrefix() {
        let p = EgressPolicy.select(satisfied:true, ipv4:false, ipv6:true)
        XCTAssertNil(p.nat64Prefix)
        XCTAssertTrue(p.description.contains("unreachable"))
    }
}
