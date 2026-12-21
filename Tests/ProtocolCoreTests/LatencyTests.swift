import XCTest
@testable import ProtocolCore

final class LatencyTests: XCTestCase {
    func testFineMedianAndPersistence() throws {
        for ms in [1.0, 251, 499, 1300, 14999] {
            var stats = QueryStats()
            stats.record(outcome: .answered, secure: true, latencyMs: ms)
            let restored = try JSONDecoder().decode(QueryStats.self, from: JSONEncoder().encode(stats))
            XCTAssertEqual(try XCTUnwrap(restored.summary().medianLatencyMs), ms, accuracy: ms < 1000 ? 5 : 50)
        }
    }

    func testTruncatedDoesNotInflateAnswers() {
        var stats = QueryStats()
        let outcome = QueryStats.outcome(blocked: false, timedOut: false, bogus: false, error: false, rcode: 0, truncated: true)
        stats.record(outcome: outcome, secure: true, latencyMs: 100)
        let summary = stats.summary()
        XCTAssertEqual(summary.truncated, 1)
        XCTAssertNil(summary.answeredShare)
        XCTAssertNil(summary.typicalLatencyMs)
    }
}
