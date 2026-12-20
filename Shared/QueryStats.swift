import Foundation

/// Hourly query counters. Counts only: no names, types or addresses are kept.
struct QueryStats: Codable, Equatable, Sendable {
    struct Bucket: Codable, Equatable, Sendable {
        /// Hours since 1970 (UTC).
        var hour: Int
        var queries = 0
        var blocked = 0
        var failed = 0
        /// Resolved answers (not blocked, not failed); the base for `secure` and latency.
        var answered = 0
        var secure = 0
        var latencyMs = 0.0
    }

    struct Summary: Equatable, Sendable {
        var queries = 0, blocked = 0, failed = 0, answered = 0, secure = 0
        var latencyMs = 0.0
        /// Oldest first; one entry per hour, zero-filled.
        var hourly: [Bucket] = []

        var blockedShare: Double? { queries > 0 ? Double(blocked) / Double(queries) : nil }
        var secureShare: Double? { answered > 0 ? Double(secure) / Double(answered) : nil }
        /// Share of non-blocked queries that got an answer (NXDOMAIN counts; timeouts, errors and bogus don't).
        var answeredShare: Double? { answered + failed > 0 ? Double(answered) / Double(answered + failed) : nil }
        var averageLatencyMs: Double? { answered > 0 ? latencyMs / Double(answered) : nil }
    }

    static let retainedHours = 48
    private(set) var buckets: [Bucket] = []

    static func hour(of date: Date) -> Int { Int((date.timeIntervalSince1970 / 3600).rounded(.down)) }

    mutating func record(at date: Date = Date(), blocked: Bool, failed: Bool, secure: Bool, latencyMs: Double) {
        let hour = Self.hour(of: date)
        if buckets.last?.hour != hour {
            // Clock moved backwards: fold into the newest bucket rather than reorder history.
            if let last = buckets.last, last.hour > hour { return record(into: buckets.count - 1, blocked, failed, secure, latencyMs) }
            buckets.append(Bucket(hour: hour))
            buckets.removeAll { $0.hour <= hour - Self.retainedHours }
        }
        record(into: buckets.count - 1, blocked, failed, secure, latencyMs)
    }

    private mutating func record(into index: Int, _ blocked: Bool, _ failed: Bool, _ secure: Bool, _ latencyMs: Double) {
        buckets[index].queries += 1
        if blocked { buckets[index].blocked += 1 }
        else if failed { buckets[index].failed += 1 }
        else {
            buckets[index].answered += 1
            if secure { buckets[index].secure += 1 }
            buckets[index].latencyMs += max(0, latencyMs)
        }
    }

    /// Totals for the `hours` ending with the current hour.
    func summary(now: Date = Date(), hours: Int = 24) -> Summary {
        let current = Self.hour(of: now)
        let first = current - hours + 1
        var byHour: [Int: Bucket] = [:]
        for bucket in buckets where bucket.hour >= first && bucket.hour <= current { byHour[bucket.hour] = bucket }
        var result = Summary()
        result.hourly = (first...current).map { byHour[$0] ?? Bucket(hour: $0) }
        for b in result.hourly {
            result.queries += b.queries; result.blocked += b.blocked; result.failed += b.failed
            result.answered += b.answered; result.secure += b.secure; result.latencyMs += b.latencyMs
        }
        return result
    }
}
