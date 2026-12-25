import XCTest
@testable import ProtocolCore

final class QueryStatsTests: XCTestCase {
    private let base = Date(timeIntervalSince1970: 1_800_000_000)
    private func at(hours: Double) -> Date { base.addingTimeInterval(hours * 3600) }
    private func answer(_ stats: inout QueryStats, _ ms: Double, at date: Date? = nil, secure: Bool = false) {
        stats.record(at: date ?? base, outcome: .answered, secure: secure, latencyMs: ms)
    }

    func testOutcomeUsesResponseCode() {
        typealias S = QueryStats
        XCTAssertEqual(S.outcome(blocked: false, timedOut: false, bogus: false, error: false, rcode: 0), .answered)
        XCTAssertEqual(S.outcome(blocked: false, timedOut: false, bogus: false, error: false, rcode: 3), .answered)  // NXDOMAIN
        XCTAssertEqual(S.outcome(blocked: false, timedOut: false, bogus: false, error: false, rcode: 2), .failed)    // SERVFAIL
        XCTAssertEqual(S.outcome(blocked: false, timedOut: false, bogus: false, error: false, rcode: 5), .failed)    // REFUSED
        XCTAssertEqual(S.outcome(blocked: false, timedOut: false, bogus: false, error: false, rcode: nil), .failed)
        XCTAssertEqual(S.outcome(blocked: false, timedOut: true, bogus: false, error: true, rcode: 2), .timedOut)
        XCTAssertEqual(S.outcome(blocked: false, timedOut: false, bogus: true, error: false, rcode: 2), .bogus)
        XCTAssertEqual(S.outcome(blocked: true, timedOut: false, bogus: false, error: false, rcode: 0), .blocked)
    }

    func testOutcomesAreCountedSeparately() {
        var stats = QueryStats()
        answer(&stats, 10, secure: true)
        answer(&stats, 30)
        stats.record(at: base, outcome: .blocked, secure: false, latencyMs: 0.1)
        stats.record(at: base, outcome: .timedOut, secure: false, latencyMs: 15_000)
        stats.record(at: base, outcome: .bogus, secure: false, latencyMs: 200)
        stats.record(at: base, outcome: .failed, secure: false, latencyMs: 4_000)
        let s = stats.summary(now: base)
        XCTAssertEqual(s.queries, 6)
        XCTAssertEqual(s.blocked, 1)
        XCTAssertEqual(s.answered, 2)
        XCTAssertEqual(s.failed, 3)
        XCTAssertEqual(s.timedOut, 1)
        XCTAssertEqual(s.bogus, 1)
        XCTAssertEqual(s.otherFailures, 1)
        XCTAssertEqual(s.secure, 1)
        XCTAssertEqual(s.averageLatencyMs, 20)      // failures don't skew reply time
        XCTAssertEqual(s.answeredShare, 2.0 / 5.0)  // blocked queries are left out
        XCTAssertEqual(s.secureShare, 0.5)
    }

    func testMedianIgnoresOutliersAndSlowIsCounted() {
        var stats = QueryStats()
        for _ in 0..<90 { answer(&stats, 2) }        // cache hits
        for _ in 0..<10 { answer(&stats, 13_000) }   // stuck lookups
        let s = stats.summary(now: base)
        XCTAssertEqual(s.averageLatencyMs!, 1301.8, accuracy: 0.01)
        XCTAssertLessThan(s.medianLatencyMs!, 5)     // typical lookup is still fast
        XCTAssertEqual(s.typicalLatencyMs, s.medianLatencyMs)
        XCTAssertEqual(s.slow, 10)
    }

    func testMedianInterpolatesWithinBin() {
        var stats = QueryStats()
        for _ in 0..<4 { answer(&stats, 60) }        // all in the 50–100 ms bin
        let median = stats.summary(now: base).medianLatencyMs!
        XCTAssertGreaterThanOrEqual(median, 50)
        XCTAssertLessThanOrEqual(median, 100)
        XCTAssertEqual(QueryStats.bin(forMs: 999.9), QueryStats.bin(forMs: 500))
        XCTAssertNotEqual(QueryStats.bin(forMs: 1000), QueryStats.bin(forMs: 999.9))
        XCTAssertEqual(QueryStats.bin(forMs: 60_000), QueryStats.latencyBounds.count)
    }

    func testSummaryCoversOnlyTheLast24HoursZeroFilled() {
        var stats = QueryStats()
        answer(&stats, 1, at: at(hours: 0))
        answer(&stats, 1, at: at(hours: 5))
        stats.record(at: at(hours: 5), outcome: .blocked, secure: false, latencyMs: 1)
        let s = stats.summary(now: at(hours: 24))
        XCTAssertEqual(s.hourly.count, 24)
        XCTAssertEqual(s.queries, 2)                 // hour 0 has fallen out
        XCTAssertEqual(s.hourly.first?.hour, QueryStats.hour(of: at(hours: 1)))
        XCTAssertEqual(s.hourly.last?.hour, QueryStats.hour(of: at(hours: 24)))
    }

    func testOldBucketsArePrunedAndBackwardClockDoesNotReorder() {
        var stats = QueryStats()
        for h in 0..<100 { answer(&stats, 1, at: at(hours: Double(h))) }
        XCTAssertLessThanOrEqual(stats.buckets.count, QueryStats.retainedHours)
        answer(&stats, 1, at: at(hours: 10))
        XCTAssertEqual(stats.buckets.map(\.hour), stats.buckets.map(\.hour).sorted())
        XCTAssertEqual(stats.buckets.last?.queries, 2)
    }

    func testEmptySummaryHasNoRatios() {
        let s = QueryStats().summary(now: base)
        XCTAssertEqual(s.queries, 0)
        XCTAssertNil(s.blockedShare)
        XCTAssertNil(s.averageLatencyMs)
        XCTAssertNil(s.medianLatencyMs)
        XCTAssertNil(s.answeredShare)
    }

    func testRoundTripsThroughJSON() throws {
        var stats = QueryStats()
        answer(&stats, 42)
        stats.record(at: base, outcome: .timedOut, secure: false, latencyMs: 15_000)
        let decoded = try JSONDecoder().decode(QueryStats.self, from: JSONEncoder().encode(stats))
        XCTAssertEqual(decoded, stats)
    }

    func testReadsFilesFromBeforeTheHistogram() throws {
        let hour = QueryStats.hour(of: base)
        let old = #"{"buckets":[{"hour":\#(hour),"queries":3,"blocked":1,"failed":0,"answered":2,"secure":1,"latencyMs":40}]}"#
        let stats = try JSONDecoder().decode(QueryStats.self, from: Data(old.utf8))
        let s = stats.summary(now: base)
        XCTAssertEqual(s.queries, 3)
        XCTAssertEqual(s.averageLatencyMs, 20)
        XCTAssertNil(s.medianLatencyMs)              // no histogram yet
        XCTAssertEqual(s.typicalLatencyMs, 20)       // falls back to the average
        XCTAssertEqual(s.timedOut, 0)
    }
}

final class DNSHealthTests: XCTestCase {
    func testDiversityAndRecovery() {
        var health = DNSHealth()
        for i in 0..<10 { health.observe(.failed, name: "x\(i).one.test", now: Double(i)) }
        XCTAssertFalse(health.limited)
        health.observe(.blocked, name: "two.test", now: 10)
        health.observe(.bogus, name: "three.test", now: 11)
        XCTAssertFalse(health.limited)
        health.observe(.timedOut, name: "two.test", now: 12)
        health.observe(.failed, name: "three.test", now: 13)
        XCTAssertTrue(health.limited)
        health.observe(.answered, name: "one.test", now: 14)
        XCTAssertTrue(health.limited)
        health.observe(.answered, name: "two.test", now: 15)
        XCTAssertFalse(health.limited)
    }

    func testBurstAndExpiry() {
        var health = DNSHealth()
        for i in 0..<8 { health.observe(.failed, name: "\(i).test", now: 1) }
        XCTAssertFalse(health.limited)
        health.observe(.failed, name: "again.test", now: 70)
        XCTAssertFalse(health.limited)
    }
}
