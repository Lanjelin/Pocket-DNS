import Foundation

/// Hourly query counters. Counts only: no names, types or addresses are kept.
struct QueryStats: Codable, Equatable, Sendable {
    enum Outcome: Equatable, Sendable {
        case truncated
        case blocked
        /// NOERROR or NXDOMAIN: the name was resolved, even if it doesn't exist.
        case answered
        case timedOut
        /// DNSSEC validation rejected the answer.
        case bogus
        /// SERVFAIL, REFUSED, other response codes or internal errors.
        case failed
    }

    /// Upper bounds (ms, exclusive) of the reply-time histogram; the last bin is open-ended.
    static let latencyBounds: [Double] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000]
    // Keep the original bins for older files and the slow counter. New
    // samples also use a finer scale, with exact boundaries at 1 and 15 s.
    static let fineBounds: [Double] = {
        var bounds = (1...100).map { Double($0) }
        bounds += stride(from: 110, through: 1000, by: 10).map { Double($0) }
        bounds += stride(from: 1100, through: 15000, by: 100).map { Double($0) }
        return bounds
    }()
    static func fineBin(_ ms: Double) -> Int {
        var lo = 0, hi = fineBounds.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if ms < fineBounds[mid] { hi = mid } else { lo = mid + 1 }
        }
        return lo
    }
    static let slowMs = 1000.0

    struct Bucket: Codable, Equatable, Sendable {
        /// Hours since 1970 (UTC).
        var hour: Int
        var queries = 0
        var blocked = 0
        /// All non-blocked queries without a usable answer, including `timedOut` and `bogus`.
        var failed = 0
        /// NOERROR/NXDOMAIN replies; the base for `secure`, `latencyMs` and `latency`.
        var answered = 0
        var secure = 0
        var latencyMs = 0.0
        var timedOut = 0
        var bogus = 0
        /// Answered replies per `latencyBounds` bin.
        var truncated = 0
        var fine = Array(repeating: 0, count: QueryStats.fineBounds.count + 1)
        var latency = QueryStats.emptyHistogram

        init(hour: Int) { self.hour = hour }

        /// Files written before 0.4.4 lack the newer fields; read them as zero.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            hour = try c.decode(Int.self, forKey: .hour)
            queries = try c.decodeIfPresent(Int.self, forKey: .queries) ?? 0
            blocked = try c.decodeIfPresent(Int.self, forKey: .blocked) ?? 0
            failed = try c.decodeIfPresent(Int.self, forKey: .failed) ?? 0
            answered = try c.decodeIfPresent(Int.self, forKey: .answered) ?? 0
            secure = try c.decodeIfPresent(Int.self, forKey: .secure) ?? 0
            latencyMs = try c.decodeIfPresent(Double.self, forKey: .latencyMs) ?? 0
            timedOut = try c.decodeIfPresent(Int.self, forKey: .timedOut) ?? 0
            bogus = try c.decodeIfPresent(Int.self, forKey: .bogus) ?? 0
            truncated = try c.decodeIfPresent(Int.self, forKey: .truncated) ?? 0
            if let values = try c.decodeIfPresent([Int].self, forKey: .fine), values.count == fine.count {
                fine = values
            }
            let bins = try c.decodeIfPresent([Int].self, forKey: .latency) ?? []
            latency = bins.count == QueryStats.emptyHistogram.count ? bins : QueryStats.emptyHistogram
        }
    }

    struct Summary: Equatable, Sendable {
        var queries = 0, blocked = 0, failed = 0, answered = 0, secure = 0
        var timedOut = 0, bogus = 0
        var latencyMs = 0.0
        var truncated = 0
        var fine = Array(repeating: 0, count: QueryStats.fineBounds.count + 1)
        var latency = QueryStats.emptyHistogram
        /// Oldest first; one entry per hour, zero-filled.
        var hourly: [Bucket] = []

        /// SERVFAIL, REFUSED and internal errors (failures other than timeouts and DNSSEC rejections).
        var otherFailures: Int { max(0, failed - timedOut - bogus) }
        var blockedShare: Double? { queries > 0 ? Double(blocked) / Double(queries) : nil }
        var secureShare: Double? { answered > 0 ? Double(secure) / Double(answered) : nil }
        /// Share of non-blocked queries that got a NOERROR or NXDOMAIN reply.
        var answeredShare: Double? { answered + failed > 0 ? Double(answered) / Double(answered + failed) : nil }
        var averageLatencyMs: Double? { answered > 0 ? latencyMs / Double(answered) : nil }

        /// Answered replies that took at least `slowMs`.
        var slow: Int {
            latency.indices.filter { QueryStats.lowerBound(ofBin: $0) >= QueryStats.slowMs }.reduce(0) { $0 + latency[$1] }
        }

        /// Median reply time, interpolated within its histogram bin. Nil without histogram data.
        var medianLatencyMs: Double? {
            let useFine = fine.contains { $0 > 0 }
            let bins = useFine ? fine : latency
            let bounds = useFine ? QueryStats.fineBounds : QueryStats.latencyBounds
            let total = bins.reduce(0, +)
            guard total > 0 else { return nil }
            let target = Double(total) / 2
            var before = 0
            for (i, count) in bins.enumerated() where count > 0 {
                if Double(before + count) >= target {
                    let lower = i == 0 ? 0 : bounds[i - 1]
                    guard i < bounds.count else { return lower }
                    let upper = bounds[i]
                    return lower + (upper - lower) * (target - Double(before)) / Double(count)
                }
                before += count
            }
            return nil
        }

        /// Median when available (new data), otherwise the average.
        var typicalLatencyMs: Double? { medianLatencyMs ?? averageLatencyMs }
    }

    static let retainedHours = 48
    static var emptyHistogram: [Int] { Array(repeating: 0, count: latencyBounds.count + 1) }
    private(set) var buckets: [Bucket] = []

    static func hour(of date: Date) -> Int { Int((date.timeIntervalSince1970 / 3600).rounded(.down)) }
    static func lowerBound(ofBin index: Int) -> Double { index == 0 ? 0 : latencyBounds[index - 1] }
    static func bin(forMs ms: Double) -> Int { latencyBounds.firstIndex { ms < $0 } ?? latencyBounds.count }

    /// Classifies a finished query. `rcode` is the response code of the reply sent to the client.
    static func outcome(blocked: Bool, timedOut: Bool, bogus: Bool, error: Bool, rcode: UInt8?, truncated: Bool = false) -> Outcome {
        if blocked { return .blocked }
        if timedOut { return .timedOut }
        if bogus { return .bogus }
        if error { return .failed }
        if truncated { return .truncated }
        return rcode == 0 || rcode == 3 ? .answered : .failed
    }

    mutating func record(at date: Date = Date(), outcome: Outcome, secure: Bool, latencyMs: Double) {
        let hour = Self.hour(of: date)
        if let last = buckets.last, last.hour >= hour {
            // Same hour, or the clock moved backwards: fold into the newest bucket.
            return add(into: buckets.count - 1, outcome, secure, latencyMs)
        }
        buckets.append(Bucket(hour: hour))
        buckets.removeAll { $0.hour <= hour - Self.retainedHours }
        add(into: buckets.count - 1, outcome, secure, latencyMs)
    }

    private mutating func add(into i: Int, _ outcome: Outcome, _ secure: Bool, _ latencyMs: Double) {
        buckets[i].queries += 1
        switch outcome {
        case .truncated: buckets[i].truncated += 1
        case .blocked: buckets[i].blocked += 1
        case .timedOut: buckets[i].failed += 1; buckets[i].timedOut += 1
        case .bogus: buckets[i].failed += 1; buckets[i].bogus += 1
        case .failed: buckets[i].failed += 1
        case .answered:
            let ms = max(0, latencyMs)
            buckets[i].answered += 1
            if secure { buckets[i].secure += 1 }
            buckets[i].latencyMs += ms
            buckets[i].fine[Self.fineBin(ms)] += 1
            buckets[i].latency[Self.bin(forMs: ms)] += 1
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
            result.timedOut += b.timedOut; result.bogus += b.bogus
            result.truncated += b.truncated
            for i in result.fine.indices { result.fine[i] += b.fine[i] }
            for i in result.latency.indices { result.latency[i] += b.latency[i] }
        }
        return result
    }
}

/// Passive signal, independent of query recording. Only short-lived, salted
/// hashes of two-label suffixes; not a public suffix or reachability test.
struct DNSHealth {
    private var failures: [(time: TimeInterval, site: Int)] = []
    private var successes = 0
    private(set) var limited = false

    mutating func observe(_ outcome: QueryStats.Outcome, name: String, now: TimeInterval) {
        switch outcome {
        case .answered:
            successes += 1
            if successes >= 2 { self = DNSHealth() }
        case .timedOut, .failed:
            let labels = name.lowercased().split(separator: ".")
            guard labels.count >= 2 else { return }
            successes = 0
            failures.removeAll { now - $0.time > 60 }
            if failures.count == 16 { failures.removeFirst() }
            failures.append((now, labels.suffix(2).joined(separator: ".").hashValue))
            if failures.count >= 5, now - failures[0].time >= 5,
               Set(failures.map { $0.site }).count >= 3 { limited = true }
        default: break
        }
    }
}

struct TunnelActivity: Codable {
    let limited: Bool
    let pausedUntil: Date?
}
