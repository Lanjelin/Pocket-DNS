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
    @Published private(set) var status: TunnelStatus = .loading
    @Published var detail = ""
    @Published var probe = "Not run"
    @Published var diagnostics = ""
    @Published var busy = false
    @Published var verificationRunning = false
    @Published var verification = "Not run"
    var resolverProbeRunning: Bool { probeEngine != nil }
    var tunnelConnected: Bool { manager?.connection.status == .connected }
    private var manager: NETunnelProviderManager?
    private var didLoad = false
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
                self.didLoad = true
                self.updateStatus()
            }
        }
    }
    private func updateStatus() {
        guard didLoad else { return }
        switch manager?.connection.status ?? .invalid {
        case .connected: status = .active
        case .connecting: status = .starting
        case .disconnecting: status = .stopping
        case .reasserting: status = .reconnecting
        default: status = .off
        }
    }
    func enable() {
        guard !busy, status == .off else { return }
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
    func disable() {
        detail = ""
        manager?.connection.stopVPNTunnel()
        updateStatus()
    }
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

enum TunnelStatus {
    case loading, off, starting, active, reconnecting, stopping

    var title: LocalizedStringKey {
        switch self {
        case .loading: "Checking status"
        case .off: "DNS is off"
        case .starting: "Starting DNS"
        case .active: "DNS is active"
        case .reconnecting: "Reconnecting"
        case .stopping: "Stopping DNS"
        }
    }

    var subtitle: LocalizedStringKey {
        switch self {
        case .active: "Unbound is resolving DNS on this iPhone."
        case .off: "Use Unbound for on-device DNS resolution."
        default: "Pocket Unbound uses a local VPN for DNS only."
        }
    }

    var isChanging: Bool {
        switch self {
        case .loading, .starting, .reconnecting, .stopping: true
        case .active, .off: false
        }
    }
}

struct ContentView: View {
    @EnvironmentObject var model: TunnelModel
    @State private var confirm = false

    private var displayedStatus: TunnelStatus { model.busy ? .starting : model.status }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    statusCard
                }

                Section {
                    NavigationLink { FiltersView() } label: {
                        Label("Filters", systemImage: "line.3.horizontal.decrease.circle")
                    }
                } footer: {
                    Text("Browse blocklists, add custom rules, and see recent queries.")
                }
                Section {
                    Text("The local VPN handles DNS only. It does not encrypt your traffic.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("Pocket Unbound")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    NavigationLink {
                        DebugView()
                    } label: {
                        Label("Debug", systemImage: "ladybug").labelStyle(.iconOnly)
                    }
                    .accessibilityLabel("Debug")
                }
            }
            .alert("Enable experimental DNS?", isPresented: $confirm) {
                Button("Enable") { model.enable() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This may replace the active VPN and interrupt DNS. Use Stop DNS or iOS Settings → VPN to restore normal DNS.")
            }
        }
    }

    private var statusCard: some View {
        let state = displayedStatus
        let active = state == .active
        return VStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(active ? Color.green.opacity(0.15) : Color.secondary.opacity(0.12))
                    .frame(width: 76, height: 76)
                if state.isChanging {
                    ProgressView()
                } else {
                    Image(systemName: active ? "checkmark.shield.fill" : "power")
                        .font(.system(size: 32, weight: .semibold))
                        .foregroundStyle(active ? Color.green : Color.secondary)
                }
            }
            .accessibilityHidden(true)

            VStack(spacing: 6) {
                Text(state.title)
                    .font(.title2.bold())
                    .accessibilityAddTraits(.isHeader)
                Text(state.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.center)

            if state == .off {
                Button { confirm = true } label: {
                    Label("Enable DNS", systemImage: "power").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            } else if active || state == .reconnecting || (state == .starting && !model.busy) {
                Button { model.disable() } label: {
                    Label("Stop DNS", systemImage: "stop.fill").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .tint(.red)
                .controlSize(.large)
            }

            if !model.detail.isEmpty {
                Text(model.detail)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: 440)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 18)
    }
}

private struct DebugView: View {
    @EnvironmentObject var model: TunnelModel

    var body: some View {
        Form {
            Section("Tunnel diagnostics") {
                Button("Refresh counters") { model.refreshDiagnostics() }
                output(model.diagnostics.isEmpty ? "No counters loaded." : model.diagnostics)
            }
            Section("Verification") {
                Text("Tests TCP through the active tunnel, then fresh IPv4-only and IPv6-only recursion plus DNSSEC. No VPN is started automatically. May take three minutes; keep the app open and avoid switching networks.")
                Button("Run verification") { model.runVerification() }
                    .disabled(model.verificationRunning || model.resolverProbeRunning)
                output(model.verification)
            }
            Section("Resolver test — no VPN needed") {
                Button("Test recursion and DNSSEC") { model.runProbe() }
                    .disabled(model.verificationRunning || model.resolverProbeRunning)
                output(model.probe)
            }
            Section("Limitations") {
                Text("IPv6-only NAT64 egress is experimental; DNS64 answer synthesis is not implemented. Long-running reliability is still being tested. Some lookups may fail while enabled.")
                Text("DNSSEC authenticates answers, but recursive DNS traffic is not encrypted. Apps with their own DNS may bypass the local resolver.")
                Text("Saved Wi-Fi and cellular DNS settings are not overwritten. The active VPN temporarily selects its local DNS destination.")
            }
        }
        .navigationTitle("Debug")
    }

    private func output(_ text: String) -> some View {
        Text(text)
            .font(.system(.footnote, design: .monospaced))
            .textSelection(.enabled)
    }
}
