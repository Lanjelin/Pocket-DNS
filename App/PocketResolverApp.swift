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
        m.localizedDescription = "Pocket DNS"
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
        case .active: "DNS tunnel is active"
        case .reconnecting: "Reconnecting"
        case .stopping: "Stopping DNS"
        }
    }

    var subtitle: LocalizedStringKey {
        switch self {
        case .active: "iOS is routing DNS to Pocket DNS on this iPhone."
        case .off: "Resolve names directly on this device."
        default: "The local DNS tunnel is changing state."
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
            ScrollView {
                VStack(spacing: 16) {
                    statusCard
                    NavigationLink { FiltersView() } label: {
                        HStack(spacing: 14) {
                            Image(systemName: "line.3.horizontal.decrease.circle.fill")
                                .font(.title2)
                                .foregroundStyle(.teal)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("Filters").font(.headline).foregroundStyle(.primary)
                                Text("Blocklists, custom rules & recent queries")
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.forward")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                        }
                        .multilineTextAlignment(.leading)
                        .padding(16)
                        .background(Color(uiColor: .secondarySystemGroupedBackground),
                                    in: RoundedRectangle(cornerRadius: 22))
                        .contentShape(RoundedRectangle(cornerRadius: 22))
                    }
                    .buttonStyle(.plain)
                    Text("DNS only. Does not encrypt your traffic.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: 500)
                .padding(.horizontal, 20)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity)
            }
            .background(Color(uiColor: .systemGroupedBackground).ignoresSafeArea())
            .navigationTitle("Pocket DNS")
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
        let mint = Color(red: 0.53, green: 0.96, blue: 0.79)
        let ink = Color(red: 0.04, green: 0.12, blue: 0.17)
        let signal = active ? mint : Color.white.opacity(0.72)

        return VStack(spacing: 16) {
            ZStack {
                Circle().strokeBorder(signal.opacity(0.14), lineWidth: 1)
                    .frame(width: 94, height: 94)
                Circle().fill(signal.opacity(0.12)).frame(width: 72, height: 72)
                if state.isChanging {
                    ProgressView().tint(signal)
                } else {
                    Image(systemName: active ? "checkmark.shield.fill" : "power")
                        .font(.system(size: 29, weight: .semibold))
                        .foregroundStyle(signal)
                }
            }
            .accessibilityHidden(true)

            VStack(spacing: 6) {
                Text(state.title)
                    .font(.title.bold())
                    .accessibilityAddTraits(.isHeader)
                Text(state.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.76))
            }
            .multilineTextAlignment(.center)

            if state == .off {
                Button { confirm = true } label: {
                    Label("Enable DNS", systemImage: "power")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                .tint(mint)
                .foregroundStyle(ink)
            } else if active || state == .reconnecting || (state == .starting && !model.busy) {
                Button { model.disable() } label: {
                    Label("Stop DNS", systemImage: "stop.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                .tint(.white)
            }

            if !model.detail.isEmpty {
                Label(model.detail, systemImage: "exclamationmark.circle")
                    .font(.footnote)
                    .foregroundStyle(Color(red: 1, green: 0.79, blue: 0.72))
                    .textSelection(.enabled)
            }
        }
        .foregroundStyle(.white)
        .padding(22)
        .frame(maxWidth: .infinity)
        .background(
            LinearGradient(colors: [active ? Color(red: 0.06, green: 0.28, blue: 0.25)
                                            : Color(red: 0.10, green: 0.20, blue: 0.26), ink],
                           startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 28)
        )
        .environment(\.colorScheme, .dark)
    }
}

private struct DebugView: View {
    @State private var stabilityEvents: [StabilityEvent] = []
    @EnvironmentObject var model: TunnelModel

    var body: some View {
        Form {
            Section("Tunnel diagnostics") {
                Button("Refresh counters") { model.refreshDiagnostics() }
                output(model.diagnostics.isEmpty ? "No counters loaded." : model.diagnostics)
            }
            Section("Stability log") {
                Text("The last 64 tunnel events are kept on this device. No domains or query contents are saved.")
                Button("Refresh event log") { stabilityEvents = StabilityLog.read().reversed() }
                if stabilityEvents.isEmpty { Text("No events available.") }
                ForEach(stabilityEvents) { event in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(event.label)
                        Text(event.date.formatted()).font(.caption).foregroundStyle(.secondary)
                    }
                }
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
            Section("About") {
                Link("Uses Unbound by NLnet Labs", destination: URL(string: "https://nlnetlabs.nl/projects/unbound/")!)
                Text("An independent app, not affiliated with NLnet Labs.")
            }
            Section("Limitations") {
                Text("IPv6-only NAT64 egress is experimental; DNS64 answer synthesis is not implemented. Long-running reliability is still being tested. Some lookups may fail while enabled.")
                Text("DNSSEC authenticates answers, but recursive DNS traffic is not encrypted. Apps with their own DNS may bypass the local resolver.")
                Text("Saved Wi-Fi and cellular DNS settings are not overwritten. The active VPN temporarily selects its local DNS destination.")
            }
        }
        .navigationTitle("Debug")
        .onAppear { stabilityEvents = StabilityLog.read().reversed() }
    }

    private func output(_ text: String) -> some View {
        Text(text)
            .font(.system(.footnote, design: .monospaced))
            .textSelection(.enabled)
    }
}
