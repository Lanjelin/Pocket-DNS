import Foundation

/// Shared location for the compiled filter. The app writes it; the tunnel extension maps it read-only.
enum FilterStore {
    static let group = "group.local.pocketdns"
    static var container: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) }
    static var compiled: URL? { container?.appendingPathComponent("filters.prf") }
    static let reloadMessage = "reloadFilters"
    static let recentLimit = 500
    static let clearRecent = "clearRecent"
    static let enableRecent = "enableRecent"
    static let disableRecent = "disableRecent"
    // Only the preference is shared on disk, never the queries.
    private static var preference: URL? { container?.appendingPathComponent("record-recent") }
    static var recording: Bool {
        guard let url = preference else { return false }
        do { return try Data(contentsOf: url) == Data([1]) }
        catch CocoaError.fileReadNoSuchFile { return true }
        catch { return false }
    }
    static func setRecording(_ enabled: Bool) -> Bool {
        guard let url = preference else { return false }
        do {
            try Data([enabled ? 1 : 0]).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        } catch { return false }
    }
    static let recentMessage = "recentQueries"
    static let statsMessage = "queryStats"
    static let resetStatsMessage = "resetQueryStats"
}

/// Hourly counters in the App Group. The tunnel is the only writer while running;
/// the app reads the file when the tunnel is off and asks the tunnel otherwise.
enum QueryStatsStore {
    private static var url: URL? {
        FilterStore.container?.appendingPathComponent("Stability", isDirectory: true).appendingPathComponent("query-stats.json")
    }

    static func read() -> QueryStats {
        guard let url, let data = try? Data(contentsOf: url),
              let stats = try? JSONDecoder().decode(QueryStats.self, from: data) else { return QueryStats() }
        return stats
    }

    static func write(_ stats: QueryStats) {
        guard let url else { return }
        do {
            let directory = url.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try JSONEncoder().encode(stats).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            // Statistics must not prevent the tunnel from handling DNS.
        }
    }

    static func clear() -> Bool {
        guard let url else { return false }
        do { try FileManager.default.removeItem(at: url); return true }
        catch CocoaError.fileNoSuchFile { return true }
        catch { return false }
    }
}

struct StabilityEvent: Codable, Identifiable {
    enum Kind: String, Codable {
        case started = "Tunnel started"
        case stopped = "Tunnel stopped"
        case startFailed = "Tunnel start failed"
        case pathOffline = "No usable network path"
        case ipv4 = "IPv4 recursion configured"
        case ipv6 = "IPv6 recursion configured"
        case nat64 = "NAT64 recursion configured"
        case dualStack = "Dual-stack recursion configured"
        case ipv4Fallback = "Dual-stack timeout; retrying over IPv4"
        case pathConfigurationFailed = "Resolver path configuration failed"
        case resolverRebuilt = "Resolver rebuilt after repeated DNS timeouts"
        case firstUsableReply = "First usable resolver reply after reconfiguration"
        case rebuildFailed = "Resolver rebuild failed; kept previous context"
    }

    enum Trigger: String, Codable {
        case pathUpdate = "network path updated"
        case checkingIPv6 = "network path updated; checking IPv6"
        case ipv6ProbePassed = "IPv6 probe passed"
        case nat64Discovered = "NAT64 prefix discovered"
        case ipv4Fallback = "dual-stack timeout; IPv4 fallback"
        case watchdog = "watchdog recovery"
    }

    var id = UUID()
    var date = Date()
    let kind: Kind
    let stopReason: Int?
    var trigger: Trigger? = nil

    var label: String {
        stopReason.map { "\(kind.rawValue) (reason \($0))" } ?? (trigger.map { "\(kind.rawValue) (\($0.rawValue))" } ?? kind.rawValue)
    }
}

/// Single writer on the tunnel state queue; the app only reads atomic snapshots.
enum StabilityLog {
    static let capacity = 200

    static func plainText(_ events: [StabilityEvent]) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = .current
        return events.map { "\(formatter.string(from: $0.date))  \($0.label)" }.joined(separator: "\n")
    }

    private static var directory: URL? {
        FilterStore.container?.appendingPathComponent("Stability", isDirectory: true)
    }

    static func read() -> [StabilityEvent] {
        guard let directory,
              let data = try? Data(contentsOf: directory.appendingPathComponent("events.json")),
              let events = try? JSONDecoder().decode([StabilityEvent].self, from: data) else { return [] }
        return Array(events.suffix(capacity))
    }

    static func record(_ kind: StabilityEvent.Kind, stopReason: Int? = nil, trigger: StabilityEvent.Trigger? = nil) {
        guard var directory else { return }
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
            var events = read()
            events.append(StabilityEvent(kind: kind, stopReason: stopReason, trigger: trigger))
            let data = try JSONEncoder().encode(Array(events.suffix(capacity)))
            try data.write(to: directory.appendingPathComponent("events.json"),
                           options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            // Diagnostics must not prevent the tunnel from handling DNS.
        }
    }
}
