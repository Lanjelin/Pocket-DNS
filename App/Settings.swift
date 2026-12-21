import SwiftUI

enum AppSettings {
    static let showHomeStats = "showHomeStats"
}

struct SettingsView: View {
    @EnvironmentObject var model: TunnelModel
    @AppStorage(AppSettings.showHomeStats) private var showHomeStats = true
    @State private var confirmReset = false

    private var versionLabel: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "unknown"
        return "\(version) (\(build))"
    }

    var body: some View {
        Form {
            Section {
                Toggle("Show statistics", isOn: $showHomeStats)
            } header: { Text("Home screen") } footer: {
                Text("Queries, blocked lookups, the share answered without a timeout or error, and average reply time for the last 24 hours. Only hourly counts are stored; no domain names.")
            }
            Section {
                Button("Reset statistics", role: .destructive) { confirmReset = true }
            } footer: { Text("Counts are kept for 48 hours on this iPhone and are not backed up.") }
            Section("About") {
                LabeledContent("Version", value: versionLabel)
                // Reported by the linked library, so it always matches the shipped resolver.
                Link("Uses Unbound \(String(cString: pr_version())) by NLnet Labs",
                     destination: URL(string: "https://nlnetlabs.nl/projects/unbound/")!)
                Text("An independent app, not affiliated with NLnet Labs.").foregroundStyle(.secondary)
            }
            Section("Limitations") {
                Text("DNSSEC authenticates answers, but recursive DNS traffic is not encrypted. Apps with their own DNS may bypass the local resolver.")
                Text("IPv6-only NAT64 egress is experimental; DNS64 answer synthesis is not implemented.")
                Text("Saved Wi-Fi and cellular DNS settings are not overwritten. The active VPN temporarily selects its local DNS destination.")
            }
            .font(.footnote)
        }
        .navigationTitle("Settings")
        .confirmationDialog("Reset statistics?", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("Reset", role: .destructive) { Task { await model.resetStats() } }
        } message: { Text("All query counts are cleared.") }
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
