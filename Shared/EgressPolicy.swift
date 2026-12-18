import Foundation

/// Network capability is not a reachability guarantee. Prefer IPv4 on dual stack
/// until real-device IPv6 testing establishes healthy recursive IPv6 transport.
enum EgressPolicy: Equatable {
    case offline
    case ipv4
    case dualStack
    case ipv6(nat64Prefix: String?)

    static func select(satisfied: Bool, ipv4: Bool, ipv6: Bool, nat64Prefix: String? = nil) -> Self {
        guard satisfied else { return .offline }
        if ipv4 { return ipv6 ? .dualStack : .ipv4 }
        if ipv6 { return .ipv6(nat64Prefix: nat64Prefix) }
        return .offline
    }
    var ipv4: Bool { self == .ipv4 || self == .dualStack }
    var ipv6: Bool {
        switch self { case .dualStack, .ipv6: return true; default: return false }
    }
    var nat64Prefix: String? {
        if case .ipv6(let prefix) = self { return prefix }; return nil
    }
    var description: String {
        switch self {
        case .offline: return "offline"
        case .ipv4: return "IPv4"
        case .dualStack: return "dual stack (IPv4 preferred)"
        case .ipv6(let prefix): return prefix.map { "IPv6 + NAT64 egress (\($0))" } ?? "IPv6 only; IPv4-only authoritative servers unreachable without NAT64"
        }
    }
}
