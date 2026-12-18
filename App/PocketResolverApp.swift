import SwiftUI
@preconcurrency import NetworkExtension

@main
struct PocketResolverApp: App {
    @StateObject private var model = TunnelModel()
    @StateObject private var filters = FilterModel()
    var body: some Scene {
        WindowGroup {
            ContentView().environmentObject(model).environmentObject(filters)
                .onAppear { filters.tunnel = model }
        }
    }
}

@MainActor
final class TunnelModel: ObservableObject {
    @Published var status = "Loading"
    @Published var detail = ""
    @Published var probe = "Not run"
    @Published var diagnostics = ""
    @Published var busy = false
    @Published var verificationRunning = false
    @Published var verification = "Not run"
    var resolverProbeRunning: Bool { probeEngine != nil }
    var tunnelConnected: Bool { manager?.connection.status == .connected }
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var probeEngine: Resolver?
    private let providerID = "local.pocketresolver.app.tunnel"

    init() {
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.updateStatus() }
        }
        load()
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--resolver-smoke") { runProbe() }
        #endif
    }
    private func load() {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            Task { @MainActor in
                if let error { self.detail = error.localizedDescription }
                self.manager = managers?.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.providerID }
                self.updateStatus()
            }
        }
    }
    private func updateStatus() {
        switch manager?.connection.status ?? .invalid {
        case .connected: status = "Active · experimental"
        case .connecting: status = "Starting"
        case .disconnecting: status = "Stopping"
        case .reasserting: status = "Reconnecting"
        default: status = "Off"
        }
    }
    func enable() {
        guard !busy else { return }
        busy = true; detail = ""
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerID
        proto.serverAddress = "On-device Unbound (no remote VPN server)"
        m.protocolConfiguration = proto
        m.localizedDescription = "Pocket Unbound · experimental"
        m.isEnabled = true
        // Deliberately no on-demand/always-on behaviour during the spike.
        m.saveToPreferences { error in
            Task { @MainActor in
                if let error { self.busy = false; self.detail = error.localizedDescription; return }
                m.loadFromPreferences { error in
                    Task { @MainActor in
                        self.busy = false
                        if let error { self.detail = error.localizedDescription; return }
                        self.manager = m
                        do { try m.connection.startVPNTunnel() } catch { self.detail = error.localizedDescription }
                        self.updateStatus()
                    }
                }
            }
        }
    }
    func disable() { manager?.connection.stopVPNTunnel() }
    /// Sends a command to the running extension; nil when the VPN is not connected.
    func message(_ text: String) async -> Data? {
        guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else { return nil }
        return await withCheckedContinuation { (c: CheckedContinuation<Data?, Never>) in
            do { try session.sendProviderMessage(Data(text.utf8)) { data in c.resume(returning: data) } }
            catch { c.resume(returning: nil) }
        }
    }
    func refreshDiagnostics() {
        guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else {
            diagnostics = "Tunnel is not active"; return
        }
        do {
            try session.sendProviderMessage(Data("status".utf8)) { data in
                Task { @MainActor in self.diagnostics = data.flatMap { String(data: $0, encoding: .utf8) } ?? "No response" }
            }
        } catch { diagnostics = error.localizedDescription }
    }
    func runProbe() {
        guard probeEngine == nil, !verificationRunning else { return }
        let engine = Resolver()
        do { try engine.start() } catch { probe = error.localizedDescription; return }
        probeEngine = engine; probe = "Resolving locally with Unbound \(engine.version)…"
        let tests: [(String, Bool?)] = [("example.com.", nil), ("dnssec.works.", false), ("dnssec-failed.org.", true)]
        let group = DispatchGroup()
        let results = ProbeResults()
        for (name, expectBogus) in tests {
            group.enter()
            engine.resolve(name, type: 1) { answer in
                let label: String
                if answer.error != 0 { label = "ERROR \(answer.error)" }
                else if expectBogus == true { label = answer.bogus ? "PASS: DNSSEC bogus rejected" : "FAIL: expected bogus" }
                else if expectBogus == false { label = answer.secure && !answer.bogus ? "PASS: DNSSEC validated" : "FAIL: not validated" }
                else { label = !answer.wire.isEmpty && !answer.bogus ? "Answer received (\(answer.wire.count) bytes)" : "No usable answer" }
                results.add("\(name) — \(label)")
                group.leave()
            }
        }
        group.notify(queue: .main) {
            self.probe = results.text()
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--resolver-smoke") {
                let report: [String: String] = ["unbound": engine.version, "results": self.probe, "timestamp": ISO8601DateFormatter().string(from: Date())]
                if let data = try? JSONSerialization.data(withJSONObject: report, options: [.sortedKeys, .prettyPrinted]),
                   let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
                    try? data.write(to: documents.appendingPathComponent("resolver-smoke.json"), options: .atomic)
                }
            }
            #endif
            engine.stop { Task { @MainActor in self.probeEngine = nil } }
        }
    }
}

private final class ProbeResults: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []
    func add(_ line: String) { lock.lock(); defer { lock.unlock() }; lines.append(line) }
    func text() -> String { lock.lock(); defer { lock.unlock() }; return lines.sorted().joined(separator: "\n") }
}

struct ContentView: View {
    @EnvironmentObject var model: TunnelModel
    @State private var confirm = false
    var body: some View {
        NavigationStack {
            Form {
                Section("On-device recursive DNS") {
                    Label(model.status, systemImage: "network.badge.shield.half.filled")
                    Text("Unbound resolves directly from this iPhone. No home server or upstream DNS service.")
                    Button("Enable experimental local VPN") { confirm = true }.disabled(model.busy)
                    Button("Stop local VPN", role: .destructive) { model.disable() }
                    if !model.detail.isEmpty { Text(model.detail).foregroundStyle(.red) }
                }
                Section("Prototype limitations") {
                    Text("UDP and TCP DNS with network-aware IPv4/IPv6 recursion. IPv6 is probed before enabling dual-stack egress. IPv6-only NAT64 egress is experimental; DNS64 answer synthesis is not implemented. Real-device IPv6 and overnight reliability remain unverified. Some lookups may fail while enabled.")
                    Text("This is not a traffic-encryption VPN. DNSSEC authenticates answers; recursive DNS traffic is not encrypted. Apps with their own DNS may bypass it.")
                    Text("Saved Wi-Fi/cellular DNS settings are not overwritten. The active VPN temporarily selects its local DNS destination.")
                }
                Section("Resolver spike — no VPN needed") {
                    Button("Test recursion and DNSSEC") { model.runProbe() }.disabled(model.verificationRunning)
                    Text(model.probe).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                }
                Section("Verification") {
                    Text("Tests TCP through the active tunnel, then fresh IPv4-only and IPv6-only recursion plus DNSSEC. No VPN is started automatically. May take three minutes; keep the app open and avoid switching networks.")
                    Button("Run verification") { model.runVerification() }.disabled(model.verificationRunning)
                    Text(model.verification).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                }
                Section("Tunnel diagnostics — counters only") {
                    Button("Refresh counters") { model.refreshDiagnostics() }
                    Text(model.diagnostics.isEmpty ? "No query history is recorded." : model.diagnostics)
                        .font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                }
                Section("Filtering") {
                    NavigationLink { FiltersView() } label: { Label("Blocklists and custom rules", systemImage: "line.3.horizontal.decrease.circle") }
                }
            }
            .navigationTitle("Pocket Unbound")
            .alert("Enable experimental DNS?", isPresented: $confirm) {
                Button("Enable") { model.enable() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This replaces the active VPN and may interrupt DNS. Use Stop local VPN or iOS Settings → VPN to restore normal DNS. Not ready for daily use.")
            }
        }
    }
}
