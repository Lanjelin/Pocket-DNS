import Foundation

/// Shared location for the compiled filter. The app writes it; the tunnel extension maps it read-only.
enum FilterStore {
    static let group = "group.local.pocketresolver"
    static var container: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) }
    static var compiled: URL? { container?.appendingPathComponent("filters.prf") }
    static let reloadMessage = "reloadFilters"
    static let recentMessage = "recentQueries"
}
