import Foundation

/// Shared location for the compiled filter. The app writes it; the tunnel extension maps it read-only.
enum FilterStore {
    static let group = "group.local.pocketresolver"
    static var container: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) }
    static var compiled: URL? { container?.appendingPathComponent("filters.prf") }
    static let reloadMessage = "reloadFilters"
    static let recentMessage = "recentQueries"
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
        case rebuildFailed = "Resolver rebuild failed; kept previous context"
    }

    var id = UUID()
    var date = Date()
    let kind: Kind
    let stopReason: Int?

    var label: String {
        stopReason.map { "\(kind.rawValue) (reason \($0))" } ?? kind.rawValue
    }
}

/// Single writer on the tunnel state queue; the app only reads atomic snapshots.
enum StabilityLog {
    private static var directory: URL? {
        FilterStore.container?.appendingPathComponent("Stability", isDirectory: true)
    }

    static func read() -> [StabilityEvent] {
        guard let directory,
              let data = try? Data(contentsOf: directory.appendingPathComponent("events.json")),
              let events = try? JSONDecoder().decode([StabilityEvent].self, from: data) else { return [] }
        return Array(events.suffix(64))
    }

    static func record(_ kind: StabilityEvent.Kind, stopReason: Int? = nil) {
        guard var directory else { return }
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
            var events = read()
            events.append(StabilityEvent(kind: kind, stopReason: stopReason))
            let data = try JSONEncoder().encode(Array(events.suffix(64)))
            try data.write(to: directory.appendingPathComponent("events.json"),
                           options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            // Diagnostics must not prevent the tunnel from handling DNS.
        }
    }
}
