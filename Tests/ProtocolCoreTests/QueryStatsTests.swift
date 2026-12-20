import XCTest
@testable import ProtocolCore

final class QueryStatsTests: XCTestCase {
    private let base = Date(timeIntervalSince1970: 1_800_000_000)
    private func at(hours: Double) -> Date { base.addingTimeInterval(hours * 3600) }

    func testOutcomesAreCountedSeparately() {
        var stats = QueryStats()
        stats.record(at: base, blocked: false, failed: false, secure: true, latencyMs: 10)
        stats.record(at: base, blocked: false, failed: false, secure: false, latencyMs: 30)
        stats.record(at: base, blocked: true, failed: false, secure: false, latencyMs: 0.1)
        stats.record(at: base, blocked: false, failed: true, secure: false, latencyMs: 15_000)
        let s = stats.summary(now: base)
        XCTAssertEqual(s.queries, 4)
        XCTAssertEqual(s.blocked, 1)
        XCTAssertEqual(s.failed, 1)
        XCTAssertEqual(s.answered, 2)
        XCTAssertEqual(s.secure, 1)
        XCTAssertEqual(s.averageLatencyMs, 20)       // blocked and failed don't skew latency
        XCTAssertEqual(s.blockedShare, 0.25)
        XCTAssertEqual(s.secureShare, 0.5)
        XCTAssertEqual(s.answeredShare, 2.0 / 3.0)   // blocked queries are left out
    }

    func testSummaryCoversOnlyTheLast24HoursZeroFilled() {
        var stats = QueryStats()
        stats.record(at: at(hours: 0), blocked: false, failed: false, secure: false, latencyMs: 1)
        stats.record(at: at(hours: 5), blocked: false, failed: false, secure: false, latencyMs: 1)
        stats.record(at: at(hours: 5), blocked: true, failed: false, secure: false, latencyMs: 1)
        let s = stats.summary(now: at(hours: 24))
        XCTAssertEqual(s.hourly.count, 24)
        XCTAssertEqual(s.queries, 2)                 // hour 0 has fallen out
        XCTAssertEqual(s.hourly.map(\.queries).reduce(0, +), 2)
        XCTAssertEqual(s.hourly.first?.hour, QueryStats.hour(of: at(hours: 1)))
        XCTAssertEqual(s.hourly.last?.hour, QueryStats.hour(of: at(hours: 24)))
    }

    func testOldBucketsArePrunedAndBackwardClockDoesNotReorder() {
        var stats = QueryStats()
        for h in 0..<100 { stats.record(at: at(hours: Double(h)), blocked: false, failed: false, secure: false, latencyMs: 1) }
        XCTAssertLessThanOrEqual(stats.buckets.count, QueryStats.retainedHours)
        stats.record(at: at(hours: 10), blocked: false, failed: false, secure: false, latencyMs: 1)
        XCTAssertEqual(stats.buckets.map(\.hour), stats.buckets.map(\.hour).sorted())
        XCTAssertEqual(stats.buckets.last?.queries, 2)
    }

    func testEmptySummaryHasNoRatios() {
        let s = QueryStats().summary(now: base)
        XCTAssertEqual(s.queries, 0)
        XCTAssertNil(s.blockedShare)
        XCTAssertNil(s.averageLatencyMs)
        XCTAssertNil(s.answeredShare)
    }

    func testRoundTripsThroughJSON() throws {
        var stats = QueryStats()
        stats.record(at: base, blocked: true, failed: false, secure: false, latencyMs: 1)
        let decoded = try JSONDecoder().decode(QueryStats.self, from: JSONEncoder().encode(stats))
        XCTAssertEqual(decoded, stats)
    }
}
