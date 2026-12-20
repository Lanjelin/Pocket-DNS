// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "PocketDNSProtocol", products: [.library(name: "ProtocolCore", targets: ["ProtocolCore"])], targets: [
    .target(name: "ProtocolCore", path: "Shared", exclude: ["Resolver.swift", "IPv6Probe.swift"], sources: ["DNSMessage.swift", "UDPPacket.swift", "EgressPolicy.swift", "VerificationDNS.swift", "FilterEngine.swift", "QueryStats.swift"]),
    .testTarget(name: "ProtocolCoreTests", dependencies: ["ProtocolCore"], path: "Tests/ProtocolCoreTests")
])
