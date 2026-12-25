import SwiftUI
import UIKit
import Darwin
import Network
import Security
@preconcurrency import NetworkExtension

@main
struct PocketDNSApp: App {
    @StateObject private var model = TunnelModel()
    @StateObject private var filters = FilterModel()
    @StateObject private var tips = TipStore()
    var body: some Scene {
        WindowGroup {
            ContentView().environmentObject(tips).environmentObject(model).environmentObject(filters)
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
    @Published private(set) var stats = QueryStats()
    var resolverProbeRunning: Bool { probeEngine != nil }
    var tunnelConnected: Bool { manager?.connection.status == .connected }
    private var manager: NETunnelProviderManager?
    private var didLoad = false
    private var observer: NSObjectProtocol?
    private var probeEngine: Resolver?
    private let providerID = "local.pocketdns.app.tunnel"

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
    var needsIntroduction: Bool { manager == nil }
    @Published var activity: TunnelActivity?
    private var activityRevision = 0

    @discardableResult
    func refreshActivity(_ command: String = "activity") async -> Bool {
        activityRevision += 1
        let revision = activityRevision
        guard status == .active, let data = await message(command),
              let value = try? JSONDecoder().decode(TunnelActivity.self, from: data) else {
            if revision == activityRevision { activity = nil }
            return false
        }
        if revision == activityRevision && status == .active { activity = value }
        return true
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
    /// Live counters from the tunnel when it runs, otherwise the last saved copy.
    private var statsRevision = 0
    func refreshStats() async {
        let revision = statsRevision
        if let data = await message(FilterStore.statsMessage),
           let live = try? JSONDecoder().decode(QueryStats.self, from: data) {
            guard revision == statsRevision else { return }
            stats = live
        } else {
            guard revision == statsRevision else { return }
            stats = QueryStatsStore.read()
        }
    }
    func changeHistory(_ enabled: Bool?) async -> Bool {
        switch manager?.connection.status {
        case .connected:
            let command = enabled.map { $0 ? FilterStore.enableRecent : FilterStore.disableRecent } ?? FilterStore.clearRecent
            return await message(command) == Data("ok".utf8)
        case .disconnected, .invalid, nil:
            guard status == .off else { return false }
            return enabled.map { FilterStore.setRecording($0) } ?? true
        default: return false
        }
    }

    func resetStats() async -> Bool {
        switch manager?.connection.status {
        case .connected:
            guard await message(FilterStore.resetStatsMessage) == Data("ok".utf8) else { return false }
        case .disconnected, .invalid, nil:
            guard QueryStatsStore.clear() else { return false }
        default: return false
        }
        statsRevision += 1
        stats = QueryStats()
        return true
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
        case .active: "Local DNS active"
        case .reconnecting: "Reconnecting"
        case .stopping: "Stopping DNS"
        }
    }

    var subtitle: LocalizedStringKey {
        switch self {
        case .active: "Routing DNS through Pocket DNS"
        case .off: "Resolve names directly on this device"
        default: "The local DNS tunnel is changing state"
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
    @EnvironmentObject var filters: FilterModel
    @AppStorage(AppSettings.showHomeStats) private var showStats = true

    @State private var introduction = false
    private var displayedStatus: TunnelStatus { model.busy ? .starting : model.status }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    statusCard
                    if showStats {
                        NavigationLink { StatisticsView() } label: {
                            HomeStatsCard(summary: model.stats.summary(),
                                      showBlocked: filters.settings.enabled && filters.entries > 0,
                                          live: model.status == .active)
                        }.buttonStyle(.plain)
                    }
                    HomeLink(title: "Filters", subtitle: "Blocklists & custom rules",
                             systemImage: "line.3.horizontal.decrease.circle.fill", tint: .teal) { FiltersView() }
                    HomeLink(title: "Recent queries", subtitle: "Search lookups, block or allow domains",
                             systemImage: "clock.arrow.circlepath", tint: .blue) { RecentView() }
                }
                .frame(maxWidth: 500)
                .padding(.horizontal, 20)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity)
            }
            .background(Color(uiColor: .systemGroupedBackground).ignoresSafeArea())
            .onAppear { filters.discardRecent() }
            .sheet(isPresented: $introduction) {
                NavigationStack {
                    List {
                        Section("On this device") {
                            Label("Pocket DNS looks up domain names directly, without a forwarding service.", systemImage: "iphone")
                            Label("DNSSEC verifies answers for signed domains.", systemImage: "checkmark.shield")
                            Label("Optional filters block unwanted domains.", systemImage: "line.3.horizontal.decrease.circle")
                        }
                        Section("Why VPN permission?") {
                            Text("iOS uses a local VPN to send DNS requests to Pocket DNS. It does not hide your IP address or encrypt your traffic.")
                            Text("Some networks block direct DNS lookups. If that happens, stop Local DNS to use the network’s DNS again.")
                        }
                        Button("Get started") {
                            introduction = false
                            model.enable()
                        }
                    }
                    .navigationTitle("Pocket DNS")
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { introduction = false } } }
                }
            }
            .task(id: model.status) {
                while model.status == .active, !Task.isCancelled {
                    await model.refreshActivity()
                    try? await Task.sleep(for: .seconds(15))
                }
            }
            .task(id: showStats) {
                // Refresh while the home screen is visible; cancelled when it is covered.
                while showStats, !Task.isCancelled {
                    await model.refreshStats()
                    try? await Task.sleep(for: .seconds(15))
                }
            }
            .onChange(of: model.status) { if showStats { Task { await model.refreshStats() } } }
            .navigationTitle("Pocket DNS")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    NavigationLink {
                        SettingsView()
                    } label: {
                        Label("Settings", systemImage: "gearshape").labelStyle(.iconOnly)
                    }
                    .accessibilityLabel("Settings")
                }
            }
        }
    }

    private var statusCard: some View {
        let state = displayedStatus
        let active = state == .active
        let mint = Color(red: 0.53, green: 0.96, blue: 0.79)
        let ink = Color(red: 0.04, green: 0.12, blue: 0.17)
        let limited = active && model.activity?.limited == true
        let signal = limited ? Color.yellow : active ? mint : Color.white.opacity(0.72)

        return VStack(spacing: 16) {
            ZStack {
                Circle().strokeBorder(signal.opacity(0.14), lineWidth: 1)
                    .frame(width: 94, height: 94)
                Circle().fill(signal.opacity(0.12)).frame(width: 72, height: 72)
                if state.isChanging {
                    ProgressView().tint(signal)
                } else {
                    Image(systemName: limited ? "exclamationmark.triangle.fill" : active ? "checkmark.shield.fill" : "power")
                        .font(.system(size: 29, weight: .semibold))
                        .foregroundStyle(signal)
                }
            }
            .accessibilityHidden(true)

            VStack(spacing: 6) {
                Text(limited ? "DNS connectivity limited" : state.title)
                    .font(.title.bold())
                    .accessibilityAddTraits(.isHeader)
                Text(limited ? "This network may be blocking DNS lookups" : state.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.76))
            }
            .multilineTextAlignment(.center)

            if state == .off {
                Button { if model.needsIntroduction { introduction = true } else { model.enable() } } label: {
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
            LinearGradient(colors: [limited ? Color(red: 0.55, green: 0.30, blue: 0.02) : active ? Color(red: 0.06, green: 0.28, blue: 0.25)
                                            : Color(red: 0.10, green: 0.20, blue: 0.26), ink],
                           startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 28)
        )
        .environment(\.colorScheme, .dark)
    }
}

struct DiagnosticsView: View {
    @State private var stabilityText = ""
    @State private var copiedLog = false
    @State private var logRevision = 0

    private var versionLabel: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "unknown"
        return "\(version) (build \(build))"
    }
    @EnvironmentObject var model: TunnelModel

    var body: some View {
        Form {
            Section("Tunnel diagnostics") {
                LabeledContent("Pocket DNS", value: versionLabel)
                Button("Refresh counters") { model.refreshDiagnostics(); Task { await model.refreshStats() } }
                output(model.diagnostics.isEmpty ? "No counters loaded." : model.diagnostics)
            }
            DailyBreakdown()
            Section("Network tools") {
                NavigationLink("Lookup & port test") { NetworkDiagnosticView() }
            }
            Section("Stability log") {
                Text("The last \(StabilityLog.capacity) tunnel events are kept on this device. No domains or query contents are saved.")
                HStack {
                    Button("Refresh event log", action: refreshLog)
                    Spacer()
                    Button {
                        UIPasteboard.general.setItems(
                            [["public.utf8-plain-text": "Pocket DNS \(versionLabel)\n\n\(stabilityText)"]],
                            options: [.localOnly: true]
                        )
                        copiedLog = true
                    } label: {
                        Label(copiedLog ? "Copied" : "Copy Log",
                              systemImage: copiedLog ? "checkmark" : "doc.on.doc")
                    }
                    .disabled(stabilityText.isEmpty)
                }
                .buttonStyle(.borderless)
                ScrollView {
                    output(stabilityText.isEmpty ? "No events available." : stabilityText)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .id(logRevision)
                .frame(height: 220)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
                .accessibilityLabel("Stability log entries")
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
        }
        .navigationTitle("Diagnostics")
        .onAppear(perform: refreshLog)
        .task { await model.refreshStats() }
    }

    private func refreshLog() {
        stabilityText = StabilityLog.plainText(StabilityLog.read().reversed())
        copiedLog = false
        logRevision &+= 1
    }

    private func output(_ text: String) -> some View {
        Text(text)
            .font(.system(.footnote, design: .monospaced))
            .textSelection(.enabled)
    }
}

private struct NetworkDiagnosticView: View {
    @EnvironmentObject private var model: TunnelModel
    @State private var hostname = "example.com"
    @State private var portText = "443"
    @State private var tls = true
    @State private var running = false
    @State private var result = ""
    @State private var phase = ""
    @State private var copiedTrace = false

    private var host: String { hostname.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var validHost: Bool { !host.isEmpty && host.utf8.count <= 253 && !host.contains(where: { $0.isWhitespace || "/:@".contains($0) }) }
    private var port: UInt16? { UInt16(portText).flatMap { $0 == 0 ? nil : $0 } }

    var body: some View {
        Form {
            Section {
                TextField("Hostname", text: $hostname)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                TextField("Port", text: $portText).keyboardType(.numberPad)
                Toggle("Use TLS", isOn: $tls)
            } header: { Text("Destination") } footer: {
                Text("Times the iPhone’s system resolver first, then compares direct A and AAAA queries if Local DNS is on. The port test tries the first IPv4 and IPv6 address returned, separately. Trace hostname connection lets iOS resolve and connect directly, without running the system lookup test first. TLS verifies the hostname; no login or application data is sent.")
            }
            .disabled(running)
            Section {
                Button("Trace lookup") { run(port: nil, tracing: true) }
                    .disabled(running || !validHost || !model.tunnelConnected)
                Button("Trace hostname connection") { run(port: port, tracing: true, native: true) }
                    .disabled(running || !validHost || port == nil || !model.tunnelConnected)
                Button("Look up hostname") { run(port: nil) }.disabled(running || !validHost)
                Button("Look up & test port") { run(port: port) }.disabled(running || !validHost || port == nil)
            }
            if running { ProgressView(phase) }
            if !result.isEmpty {
                Section("Results") {
                    Text(result).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                    Button {
                        UIPasteboard.general.setItems([["public.utf8-plain-text": result]], options: [.localOnly: true])
                        copiedTrace = true
                    } label: {
                        Label(copiedTrace ? "Copied" : "Copy results", systemImage: copiedTrace ? "checkmark" : "doc.on.doc")
                    }
                    .disabled(running)
                }
            }
        }
        .navigationTitle("Lookup & port test")
    }

    private func run(port: UInt16?, tracing: Bool = false, native: Bool = false) {
        let host = host, useTLS = tls
        let tunnelActive = model.tunnelConnected
        let started = Date()
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        copiedTrace = false
        result = "Pocket DNS build \(build)\n\(host)\nStarted: \(started.formatted(date: .abbreviated, time: .standard))\nLocal DNS: \(tunnelActive ? "on" : "off")"
        phase = "Waiting for iOS lookup…"
        running = true
        Task {
            defer { running = false }
            let traceID = UUID().uuidString
            var armed = false
            if tracing {
                phase = "Starting tunnel trace…"
                armed = await model.message("lookup-trace-start \(traceID) \(host)") == Data("ready".utf8)
                guard armed else { result += "\n\nCould not start tunnel trace. Check that Local DNS is active."; return }
                phase = "Waiting for iOS lookup…"
            }
            var lookup: NetworkDiagnostic.Lookup?
            if native, let port {
                phase = "Connecting by hostname…"
                let check = await NetworkDiagnostic.connect(host, host: host, port: port, tls: useTLS, timeoutSeconds: 35)
                result += "\n\nNative hostname \(useTLS ? "TLS" : "TCP") port \(port) (DNS + connection): \(check)"
            } else {
                let lookupStart = DispatchTime.now()
                let reply = await NetworkDiagnostic.lookup(host)
                result += "\n\nSystem lookup: \(NetworkDiagnostic.elapsed(since: lookupStart))"
                if let error = reply.error {
                    result += " — \(error)"
                } else {
                    result += "\nIPv4: \(reply.v4.isEmpty ? "none" : reply.v4.joined(separator: ", "))"
                    result += "\nIPv6: \(reply.v6.isEmpty ? "none" : reply.v6.joined(separator: ", "))"
                }
                lookup = reply
            }
            if armed {
                phase = "Collecting tunnel trace…"
                let data = await model.message("lookup-trace-stop \(traceID)")
                let trace = data.map { String(decoding: $0, as: UTF8.self) } ?? "Trace unavailable (tunnel disconnected or trace expired)."
                result += "\n\nTunnel trace (offsets from capture start)\n" + trace
            }
            phase = "Checking DNS replies and connections…"
            let canProbe = tunnelActive && model.tunnelConnected
            async let direct = NetworkDiagnostic.directComparison(host, active: canProbe, after: native ? "hostname connection" : "system lookup")
            if let port, let reply = lookup, reply.error == nil {
                async let v4 = NetworkDiagnostic.connect(reply.v4.first, host: host, port: port, tls: useTLS)
                async let v6 = NetworkDiagnostic.connect(reply.v6.first, host: host, port: port, tls: useTLS)
                let checks = await (v4, v6)
                result += "\n\n\(useTLS ? "TLS" : "TCP") port \(port)\nIPv4: \(checks.0)\nIPv6: \(checks.1)"
            }
            let directResult = await direct
            result += "\n\n" + directResult
        }
    }
}

private enum NetworkDiagnostic {
    struct Lookup: Sendable {
        var v4: [String] = [], v6: [String] = []
        var error: String?
    }

    nonisolated static func elapsed(since start: DispatchTime) -> String {
        "\((DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000) ms"
    }

    nonisolated static func directComparison(_ host: String, active: Bool, after: String) async -> String {
        guard active else { return "Direct Pocket DNS: skipped (Local DNS off)" }
        async let a = direct(host, type: 1)
        async let aaaa = direct(host, type: 28)
        return await "Direct Pocket DNS (198.18.0.1, after \(after))\nA: \(a)\nAAAA: \(aaaa)"
    }

    nonisolated private static func direct(_ host: String, type: UInt16) async -> String {
        let name = host.hasSuffix(".") ? String(host.dropLast()) : host
        var query: [UInt8] = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        Wire.put16(UInt16.random(in: UInt16.min...UInt16.max), &query, 0)
        for label in name.split(separator: ".", omittingEmptySubsequences: false) {
            let bytes = Array(label.utf8)
            guard (1...63).contains(bytes.count), bytes.allSatisfy({
                (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95
            }) else { return "Use an ASCII DNS hostname" }
            query.append(UInt8(bytes.count))
            query.append(contentsOf: bytes)
        }
        query += [0, UInt8(type >> 8), UInt8(type & 255), 0, 1]
        let payload = Data(query)
        guard let question = DNSQuestion(payload) else { return "Invalid DNS hostname" }
        return await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "local.pocketdns.debug.dns")
            let connection = NWConnection(host: "198.18.0.1", port: 53, using: .udp)
            let start = DispatchTime.now()
            let finish: (String) -> Void = { message in
                guard connection.stateUpdateHandler != nil else { return }
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: "\(message) (\(elapsed(since: start)))")
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: payload, completion: .contentProcessed { error in
                        if let error { finish("Send failed: \(error)"); return }
                        guard connection.stateUpdateHandler != nil else { return }
                        connection.receiveMessage { data, _, _, error in
                            if let error { finish("Receive failed: \(error)"); return }
                            guard let data, data.count >= question.questionEnd,
                                  data.prefix(2) == payload.prefix(2), data[2] & 0x80 != 0,
                                  data[12..<question.questionEnd] == payload[12..<question.questionEnd] else {
                                finish("Unexpected DNS response"); return
                            }
                            guard data[2] & 0x02 == 0 else { finish("Truncated UDP reply"); return }
                            let reply = DNSReplySummary(data, question: question)
                            finish(([reply.code, reply.outcome] + reply.records).joined(separator: " · "))
                        }
                    })
                case .failed(let error), .waiting(let error): finish("Unavailable: \(error)")
                default: break
                }
            }
            queue.asyncAfter(deadline: .now() + 5, execute: DispatchWorkItem { finish("Timed out") })
            connection.start(queue: queue)
        }
    }

    nonisolated static func lookup(_ host: String) async -> Lookup {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var hints = addrinfo()
                hints.ai_family = AF_UNSPEC
                hints.ai_socktype = SOCK_STREAM
                var head: UnsafeMutablePointer<addrinfo>?
                let status = getaddrinfo(host, nil, &hints, &head)
                guard status == 0, let head else {
                    continuation.resume(returning: Lookup(error: "getaddrinfo \(status): \(String(cString: gai_strerror(status)))"))
                    return
                }
                defer { freeaddrinfo(head) }
                var result = Lookup()
                var cursor: UnsafeMutablePointer<addrinfo>? = head
                while let current = cursor {
                    let entry = current.pointee
                    cursor = entry.ai_next
                    guard entry.ai_family == AF_INET || entry.ai_family == AF_INET6, let addr = entry.ai_addr else { continue }
                    var numeric = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    guard getnameinfo(addr, entry.ai_addrlen, &numeric, socklen_t(numeric.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
                    let value = String(cString: numeric)
                    if entry.ai_family == AF_INET {
                        if !result.v4.contains(value) { result.v4.append(value) }
                    } else if !result.v6.contains(value) { result.v6.append(value) }
                }
                continuation.resume(returning: result)
            }
        }
    }

    nonisolated static func connect(_ address: String?, host: String, port: UInt16, tls: Bool, timeoutSeconds: Int = 8) async -> String {
        guard let address, let endpointPort = NWEndpoint.Port(rawValue: port) else { return "Skipped (no address)" }
        return await withCheckedContinuation { continuation in
            let parameters: NWParameters
            if tls {
                let options = NWProtocolTLS.Options()
                let name = host.hasSuffix(".") ? String(host.dropLast()) : host
                sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, name)
                parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
            } else {
                parameters = .tcp
            }
            let queue = DispatchQueue(label: "local.pocketdns.debug.connection")
            let connection = NWConnection(host: NWEndpoint.Host(address), port: endpointPort, using: parameters)
            let start = DispatchTime.now()
            // State callbacks and timeout run on the same serial queue.
            let timeout = DispatchWorkItem { [weak connection] in
                guard let connection, connection.stateUpdateHandler != nil else { return }
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: "\(address) — timed out after \(timeoutSeconds) s")
            }
            connection.stateUpdateHandler = { state in
                let message: String
                switch state {
                case .ready:
                    let ms = (DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
                    message = "connected (\(ms) ms)"
                case .failed(let error): message = "failed: \(error) (\(elapsed(since: start)))"
                case .waiting(let error): message = "not reachable now: \(error) (\(elapsed(since: start)))"
                default: return
                }
                guard connection.stateUpdateHandler != nil else { return }
                connection.stateUpdateHandler = nil
                timeout.cancel()
                connection.cancel()
                continuation.resume(returning: "\(address) — \(message)")
            }
            queue.asyncAfter(deadline: .now() + .seconds(timeoutSeconds), execute: timeout)
            connection.start(queue: queue)
        }
    }
}

private struct StatisticsView: View {
    @EnvironmentObject var model: TunnelModel
    var body: some View {
        List {
            DailyBreakdown()
            Section("Reading the home card") {
                Text("Answered is the share of successful lookups, excluding blocked requests and truncated replies. A truncated reply asks the client to try again over TCP.")
                Text("Typical reply is the estimated median: roughly half of answers arrived faster. The average is more affected by long waits.")
                Text("Blocked counts requests stopped by your filters. Slow counts successful replies taking at least one second.")
            }
        }
        .navigationTitle("Statistics")
        .task { await model.refreshStats() }
        .refreshable { await model.refreshStats() }
    }
}

private struct DailyBreakdown: View {
    @EnvironmentObject var model: TunnelModel
    var body: some View {
            Section {
                let day = model.stats.summary()
                LabeledContent("Queries", value: day.queries.formatted())
                LabeledContent("Blocked", value: day.blocked.formatted())
                LabeledContent("Answered", value: day.answered.formatted())
                LabeledContent("Truncated", value: day.truncated.formatted())
                LabeledContent("Timed out", value: day.timedOut.formatted())
                LabeledContent("Server failures", value: day.otherFailures.formatted())
                LabeledContent("DNSSEC rejected", value: day.bogus.formatted())
                LabeledContent("Slow (1 s or more)", value: day.slow.formatted())
                LabeledContent("Median reply", value: day.medianLatencyMs.map(Self.milliseconds) ?? "–")
                LabeledContent("Average reply", value: day.averageLatencyMs.map(Self.milliseconds) ?? "–")
                LabeledContent("DNSSEC-signed answers", value: day.secureShare.map {
                    "\(day.secure.formatted()) · \($0.formatted(.percent.precision(.fractionLength(1))))"
                } ?? "–")
            } header: { Text("Last 24 hours") } footer: {
                Text("Answered means a normal reply or \"no such domain\"; reply times cover answered lookups only. Server failures include SERVFAIL and REFUSED. Signed answers were proven genuine with DNSSEC; many large sites don't sign their domains, so a low share is normal.")
            }
    }

    private static func milliseconds(_ ms: Double) -> String {
        ms >= 1000 ? (ms / 1000).formatted(.number.precision(.fractionLength(2))) + " s"
                   : ms.formatted(.number.precision(.fractionLength(ms < 10 ? 1 : 0))) + " ms"
    }

 }
