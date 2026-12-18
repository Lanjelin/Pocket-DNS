import XCTest
@testable import ProtocolCore
final class VerificationTests: XCTestCase {
    private let query = VerificationDNS.query(id: 123)
    private func answer() -> Data {
        var b = [UInt8](query); b[2] = 0x81; b[3] = 0x80; b[7] = 1
        b += [0xc0,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1]
        return Data(b)
    }
    func testAnswer() { XCTAssertTrue(VerificationDNS.validAnswer(answer(), query: query)) }
    func testAllTruncations() {
        let full = answer()
        for n in 0..<full.count { XCTAssertFalse(VerificationDNS.validAnswer(Data(full.prefix(n)), query: query)) }
    }
    func testRejectMismatchesAndErrors() {
        for (index, value) in [(0,UInt8(4)), (2,0x83), (2,0x01), (3,0x82), (7,0), (13,UInt8(ascii:"x"))] {
            var b = [UInt8](answer()); b[index] = value
            XCTAssertFalse(VerificationDNS.validAnswer(Data(b), query: query))
        }
    }
    func testRejectMalformedRecordAndTrailingBytes() {
        var b = answer(); b.append(0); XCTAssertFalse(VerificationDNS.validAnswer(b, query: query))
        b = answer(); b[b.count-5] = 5; XCTAssertFalse(VerificationDNS.validAnswer(b, query: query))
    }
}
