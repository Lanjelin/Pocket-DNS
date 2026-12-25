import SwiftUI

enum AppSettings {
    static let showHomeStats = "showHomeStats"
}

/// Project links shown in Settings → About. Forks: point these at your own repository.
enum AppLinks {
    static let source = URL(string: "https://github.com/Lanjelin/Pocket-DNS")!
    static let feedback = URL(string: "https://github.com/Lanjelin/Pocket-DNS/issues")!
    static let privacy = URL(string: "https://github.com/Lanjelin/Pocket-DNS#privacy")!
    static let unbound = URL(string: "https://nlnetlabs.nl/projects/unbound/")!
}

struct SettingsView: View {
    @EnvironmentObject var model: TunnelModel
    @AppStorage(AppSettings.showHomeStats) private var showHomeStats = true
    @EnvironmentObject var filters: FilterModel
    @State private var historyBusy = false
    @State private var historyFailed = false
    @State private var confirmClear = false

    private func changeHistory(_ enabled: Bool?) {
        historyBusy = true
        Task {
            let success = await model.changeHistory(enabled)
            filters.discardRecent()
            filters.recording = FilterStore.recording
            historyFailed = !success
            historyBusy = false
        }
    }

    @State private var resetFailed = false
    @State private var confirmReset = false

    private var versionLabel: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "unknown"
        return "\(version) (\(build))"
    }

    var body: some View {
        Form {
            Section {
                Toggle(isOn: $showHomeStats) {
                    SettingsLabel("Show statistics", systemImage: "chart.bar.xaxis")
                }
                Button(role: .destructive) { confirmReset = true } label: {
                    SettingsLabel("Reset statistics", systemImage: "arrow.counterclockwise", tint: .red)
                }
            } header: { Text("Statistics") } footer: {
                Text("Shown on the home screen for the last 24 hours. Only hourly counts are kept, for 48 hours, on this iPhone; no domain names.")
            }

            Section {
                Toggle(isOn: Binding(get: { filters.recording }, set: { changeHistory($0) })) {
                    SettingsLabel("Record recent queries", systemImage: "clock")
                }
                Button(role: .destructive) { confirmClear = true } label: {
                    SettingsLabel("Clear recent queries", systemImage: "trash", tint: .red)
                }.disabled(!filters.recording)
            } header: { Text("Privacy") } footer: {
                Text("Keeps up to 500 queries in memory. Turning this off clears the history without affecting statistics.")
            }
            .disabled(historyBusy)
            .confirmationDialog("Clear recent queries?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear", role: .destructive) { changeHistory(nil) }
            }
            .alert("Could not confirm history change", isPresented: $historyFailed) {
                Button("OK", role: .cancel) {}
            } message: { Text("Check that Local DNS has finished connecting or disconnecting and try again.") }

            Section {
                NavigationLink { DiagnosticsView() } label: {
                    SettingsLabel("Diagnostics", systemImage: "stethoscope")
                }
            }

            Section {
                SettingsRow("Version", systemImage: "info.circle") {
                    Text(versionLabel).foregroundStyle(.secondary)
                }
                SettingsLink("Unbound \(String(cString: pr_version())) by NLnet Labs",
                             systemImage: "server.rack", destination: AppLinks.unbound)
                NavigationLink { LimitationsView() } label: {
                    SettingsLabel("Limitations", systemImage: "exclamationmark.triangle")
                }
                SettingsLink("Send feedback", systemImage: "exclamationmark.bubble", destination: AppLinks.feedback)
                SettingsLink("Source code", systemImage: "chevron.left.forwardslash.chevron.right", destination: AppLinks.source)
                SettingsLink("Privacy", systemImage: "hand.raised", destination: AppLinks.privacy)
                NavigationLink { CoffeeView() } label: {
                    SettingsLabel("Buy me a coffee", systemImage: "cup.and.saucer")
                }
            } header: { Text("About") } footer: {
                VStack(spacing: 6) {
                    Text("Made with \(Text(Image(systemName: "heart.fill")).foregroundStyle(.pink)) for the open-source community")
                    Text("Not affiliated with NLnet Labs.").font(.caption2)
                }
                .frame(maxWidth: .infinity)
                .multilineTextAlignment(.center)
                .padding(.top, 12)
            }
        }
        .navigationTitle("Settings")
        .alert("Could not reset statistics", isPresented: $resetFailed) {
            Button("OK", role: .cancel) {}
        } message: { Text("Wait for Local DNS to finish connecting or disconnecting, then try again.") }
        .confirmationDialog("Reset statistics?", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("Reset", role: .destructive) { Task { resetFailed = !(await model.resetStats()) } }
        } message: { Text("All query counts are cleared.") }
    }
}

private struct LimitationsView: View {
    var body: some View {
        Form {
            Section {
                Text("DNSSEC proves answers are genuine, but DNS lookups are not encrypted. Your network can still see which names are looked up.")
                Text("Apps with their own encrypted DNS bypass Pocket DNS.")
                Text("Only one VPN can be active. If iOS stops the tunnel, the phone falls back to the network's normal DNS.")
                Text("Networks that block DNS to the internet prevent lookups. Turn Pocket DNS off there.")
                Text("On IPv6-only networks, IPv4-only services may not load: DNS64 is not implemented.")
                Text("Saved Wi-Fi and cellular DNS settings are not changed.")
            }
        }
        .navigationTitle("Limitations")
    }
}

/// Icon + title in the Settings style: grey icon column, primary text.
private struct SettingsLabel: View {
    let title: String, systemImage: String, tint: Color?
    init(_ title: String, systemImage: String, tint: Color? = nil) {
        self.title = title; self.systemImage = systemImage; self.tint = tint
    }
    var body: some View {
        Label {
            Text(title).foregroundStyle(tint ?? .primary)
        } icon: {
            Image(systemName: systemImage).foregroundStyle(tint ?? .secondary)
        }
    }
}

private struct SettingsRow<Trailing: View>: View {
    let title: String, systemImage: String
    @ViewBuilder let trailing: () -> Trailing
    init(_ title: String, systemImage: String, @ViewBuilder trailing: @escaping () -> Trailing) {
        self.title = title; self.systemImage = systemImage; self.trailing = trailing
    }
    var body: some View {
        HStack {
            SettingsLabel(title, systemImage: systemImage)
            Spacer(minLength: 8)
            trailing()
        }
    }
}

/// External link row with a trailing ↗.
private struct SettingsLink: View {
    let title: String, systemImage: String, destination: URL
    init(_ title: String, systemImage: String, destination: URL) {
        self.title = title; self.systemImage = systemImage; self.destination = destination
    }
    var body: some View {
        Link(destination: destination) {
            SettingsRow(title, systemImage: systemImage) {
                Image(systemName: "arrow.up.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityHint("Opens in Safari")
    }
}

/// Navigation row used on the home screen.
struct HomeLink<Destination: View>: View {
    let title: LocalizedStringKey, subtitle: LocalizedStringKey, systemImage: String, tint: Color
    @ViewBuilder let destination: () -> Destination

    var body: some View {
        NavigationLink(destination: destination) {
            HStack(spacing: 14) {
                Image(systemName: systemImage)
                    .font(.title2)
                    .foregroundStyle(tint)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.headline).foregroundStyle(.primary)
                    Text(subtitle).font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                Image(systemName: "chevron.forward")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .multilineTextAlignment(.leading)
            .padding(16)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
            .contentShape(RoundedRectangle(cornerRadius: 22))
        }
        .buttonStyle(.plain)
    }
}

/// Compact 24-hour summary: a row of numbers over an hourly bar strip.
struct HomeStatsCard: View {
    let summary: QueryStats.Summary
    let showBlocked: Bool
    let live: Bool

    private static let bar = Color.teal
    private static let blockedBar = Color.orange

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Text("Last 24 hours")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if !live {
                    Text("Paused").font(.caption).foregroundStyle(.tertiary)
                }
            }
            HStack(alignment: .top, spacing: 0) {
                tile(summary.queries.formatted(.number.notation(.compactName)), "Queries")
                if showBlocked {
                    tile(summary.blocked.formatted(.number.notation(.compactName)), "Blocked",
                         detail: summary.blockedShare.map { $0.formatted(.percent.precision(.fractionLength(0))) },
                         accent: Self.blockedBar)
                }
                tile(summary.answeredShare.map { percent($0) } ?? "–", "Answered")
                tile(summary.typicalLatencyMs.map { latency($0) } ?? "–", "Typical reply")
            }
            bars
        }
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
    }

    private func tile(_ value: String, _ label: LocalizedStringKey, detail: String? = nil, accent: Color? = nil) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(value)
                    .font(.title3.weight(.semibold))
                    .monospacedDigit()
                if let detail {
                    Text(detail).font(.caption.weight(.medium)).foregroundStyle(accent ?? .secondary)
                }
            }
            .lineLimit(1)
            .minimumScaleFactor(0.7)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var bars: some View {
        let peak = max(summary.hourly.map(\.queries).max() ?? 0, 1)
        return HStack(alignment: .bottom, spacing: 2) {
            ForEach(summary.hourly, id: \.hour) { hour in
                let total = CGFloat(hour.queries) / CGFloat(peak)
                let blocked = showBlocked ? CGFloat(hour.blocked) / CGFloat(peak) : 0
                VStack(spacing: 0) {
                    Spacer(minLength: 0)
                    if hour.queries == 0 {
                        RoundedRectangle(cornerRadius: 1).fill(.quaternary).frame(height: 2)
                    } else {
                        VStack(spacing: 0) {
                            Rectangle().fill(Self.bar.opacity(0.55)).frame(height: max(2, 30 * (total - blocked)))
                            if blocked > 0 { Rectangle().fill(Self.blockedBar.opacity(0.8)).frame(height: max(1.5, 30 * blocked)) }
                        }
                        .clipShape(RoundedRectangle(cornerRadius: 2))
                    }
                }
                .frame(maxWidth: .infinity)
            }
        }
        .frame(height: 32)
        .accessibilityHidden(true)
    }

    private func percent(_ share: Double) -> String {
        // Never round a failure up to a perfect score.
        share < 1 && share >= 0.995 ? ">99%" : share.formatted(.percent.precision(.fractionLength(0)))
    }

    private func latency(_ ms: Double) -> String {
        ms >= 1000 ? (ms / 1000).formatted(.number.precision(.fractionLength(1))) + " s"
                   : "\(Int(ms.rounded())) ms"
    }

    private var accessibilityText: String {
        var parts = ["Last 24 hours: \(summary.queries) queries"]
        if showBlocked { parts.append("\(summary.blocked) blocked") }
        if let share = summary.answeredShare { parts.append("\(percent(share)) answered") }
        if let ms = summary.typicalLatencyMs { parts.append("typical reply \(latency(ms))") }
        return parts.joined(separator: ", ")
    }
}
