import SwiftUI
import UIKit
import Foundation

// AdGuard HostlistsRegistry: the same catalogue AdGuard Home offers under "Add blocklist".
struct CatalogueEntry: Codable, Identifiable, Hashable {
    let filterId: Int, name: String, groupId: Int, downloadUrl: String
    let description: String?, homepage: String?, deprecated: Bool?
    var id: Int { filterId }
}
struct CatalogueGroup: Codable, Hashable { let groupId: Int, groupName: String, displayNumber: Int }
struct Catalogue: Codable { let filters: [CatalogueEntry], groups: [CatalogueGroup] }

struct FilterListRef: Codable, Hashable, Identifiable {
    var id: String          // "adguard-<filterId>" or "url-<uuid>"
    var name: String
    var url: String
}

struct FilterSettings: Codable {
    var enabled = true
    var lists: [FilterListRef] = []
    var customRules = ""
    var lastUpdated: Date?
    var updated: [String: Date]?
    var stats: [String: FilterListStats] = [:]
    var errors: [String: String] = [:]
}

struct RecentQuery: Identifiable, Hashable {
    let id = UUID()
    let failed: Bool, slow: Bool
    let name: String, type: String, decision: String, list: String?
    let timestamp: Date?, outcome: String, rcode: String?, records: String?, duration: String?, transport: String?, delivery: String?

    var typeLabel: String { ["1": "A", "28": "AAAA", "5": "CNAME", "15": "MX", "16": "TXT", "65": "HTTPS"][type] ?? "TYPE" + type }
    var filterLabel: String { decision == "block" ? "Blocked" : decision == "allow" ? "Explicitly allowed" : "Not blocked" }
    var timeLabel: String { timestamp?.formatted(date: .omitted, time: .standard) ?? "—" }

    init(_ row: [String: String]) {
        failed = row["failed"] == "1"
        slow = row["slow"] == "1"
        name = row["name"] ?? "?"
        type = row["type"] ?? "?"
        decision = row["decision"] ?? "pass"
        list = row["list"]
        timestamp = row["timestamp"].flatMap(Double.init).map { Date(timeIntervalSince1970: $0) }
        outcome = row["outcome"] ?? "Not recorded"
        rcode = row["rcode"]
        records = row["records"]
        duration = row["duration"]
        transport = row["transport"]
        delivery = row["delivery"]
    }
}

@MainActor
final class FilterModel: ObservableObject {
    static let catalogueURL = URL(string: "https://adguardteam.github.io/HostlistsRegistry/assets/filters.json")!
    static let customName = "Custom rules"
    nonisolated static let maxListBytes = 50 << 20

    @Published var settings = FilterSettings()
    @Published var catalogue: Catalogue?
    @Published var status = ""
    @Published var working = false
    @Published var entries = 0
    @Published var recent: [RecentQuery] = []
    weak var tunnel: TunnelModel?
    private var rerun = false
    private var refreshRequested = false

    private var settingsURL: URL? { FilterStore.container?.appendingPathComponent("filter-settings.json") }
    private var catalogueCache: URL? { FilterStore.container?.appendingPathComponent("catalogue.json") }

    init() {
        if let url = settingsURL, let data = try? Data(contentsOf: url), let s = try? JSONDecoder().decode(FilterSettings.self, from: data) { settings = s }
        if let url = catalogueCache, let data = try? Data(contentsOf: url) { catalogue = try? JSONDecoder().decode(Catalogue.self, from: data) }
        if let url = FilterStore.compiled {
            Task {
                let count = await Task.detached { FilterSet(contentsOf: url)?.entryCount ?? 0 }.value
                if !working && entries == 0 { entries = count }
            }
        }
        if FilterStore.container == nil { status = "App Group unavailable; filtering cannot be shared with the VPN." }
    }

    private func save() {
        guard let url = settingsURL, let data = try? JSONEncoder().encode(settings) else { return }
        try? data.write(to: url, options: .atomic)
    }

    func refreshCatalogue() async {
        do {
            let data = try await fetch(Self.catalogueURL)
            catalogue = try JSONDecoder().decode(Catalogue.self, from: data)
            if let url = catalogueCache { try? data.write(to: url, options: .atomic) }
        } catch { status = "Catalogue: \(error.localizedDescription)" }
    }

    func isEnabled(_ e: CatalogueEntry) -> Bool { settings.lists.contains { $0.id == "adguard-\(e.filterId)" } }

    func setEnabled(_ e: CatalogueEntry, _ on: Bool) {
        let id = "adguard-\(e.filterId)"
        settings.lists.removeAll { $0.id == id }
        if on { settings.lists.append(FilterListRef(id: id, name: e.name, url: e.downloadUrl)) }
        save(); Task { await apply(download: false) }
    }

    func addURL(name: String, url: String) -> String? {
        guard let u = URL(string: url.trimmingCharacters(in: .whitespaces)), u.scheme == "https", u.host != nil else { return "Use an https:// list URL." }
        let title = name.trimmingCharacters(in: .whitespaces).isEmpty ? (u.host ?? url) : name
        settings.lists.append(FilterListRef(id: "url-\(UUID().uuidString)", name: title, url: u.absoluteString))
        save(); Task { await apply(download: false) }
        return nil
    }

    func remove(_ ref: FilterListRef) {
        settings.lists.removeAll { $0.id == ref.id }
        if let dir = listCache { try? FileManager.default.removeItem(at: dir.appendingPathComponent(ref.id + ".txt")) }
        save(); Task { await apply(download: false) }
    }

    func setMaster(_ on: Bool) { settings.enabled = on; save(); Task { await apply(download: false) } }

    func saveRules(_ text: String) { settings.customRules = text; save(); Task { await apply(download: false) } }

    /// Appends a rule from the recent-queries view, replacing an opposite rule for the same name.
    func addRule(name: String, allow: Bool) {
        let host = name.hasSuffix(".") ? String(name.dropLast()) : name
        let block = "||\(host)^", exception = "@@||\(host)^"
        var lines = settings.customRules.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        lines.removeAll { $0.trimmingCharacters(in: .whitespaces) == block || $0.trimmingCharacters(in: .whitespaces) == exception }
        while lines.last?.isEmpty == true { lines.removeLast() }
        lines.append(allow ? exception : block)
        saveRules(lines.joined(separator: "\n"))
    }

    private var listCache: URL? {
        guard let dir = FilterStore.container?.appendingPathComponent("lists", isDirectory: true) else { return nil }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private nonisolated func fetch(_ url: URL) async throws -> Data {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
        request.setValue("PocketDNS", forHTTPHeaderField: "User-Agent")
        let (bytes, response) = try await URLSession.shared.bytes(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "Filters", code: 1, userInfo: [NSLocalizedDescriptionKey: "HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)"])
        }
        let tooLarge = NSError(domain: "Filters", code: 2, userInfo: [NSLocalizedDescriptionKey: "List larger than 50 MB"])
        guard response.expectedContentLength <= Self.maxListBytes else { bytes.task.cancel(); throw tooLarge }
        var data = Data()
        for try await byte in bytes {
            guard data.count < Self.maxListBytes else { bytes.task.cancel(); throw tooLarge }
            data.append(byte)
        }
        return data
    }

    /// Downloads (optionally), compiles and hands the result to the running VPN. Calls made while busy coalesce.
    func apply(download: Bool) async {
        refreshRequested = refreshRequested || download
        if working { rerun = true; return }
        working = true
        defer { working = false }
        repeat {
            rerun = false
            let refresh = refreshRequested
            refreshRequested = false
            await applyOnce(download: refresh)
        } while rerun
    }

    private func applyOnce(download: Bool) async {
        guard let compiledURL = FilterStore.compiled, let cache = listCache else { status = "App Group unavailable"; return }
        let selected = Set(settings.lists.map { $0.id })
        var errors = settings.errors.filter { selected.contains($0.key) }
        var dates = (settings.updated ?? [:]).filter { selected.contains($0.key) }
        var ids: [String] = []
        var sources: [(name: String, text: String)] = []
        if settings.enabled {
            if !settings.customRules.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { ids.append("custom"); sources.append((Self.customName, settings.customRules)) }
            for ref in settings.lists {
                let file = cache.appendingPathComponent(ref.id + ".txt")
                if download || !FileManager.default.fileExists(atPath: file.path) {
                    status = "Downloading \(ref.name)…"
                    do {
                        guard let url = URL(string: ref.url) else { throw URLError(.badURL) }
                        let bytes = try await fetch(url)
                        try await Task.detached { try bytes.write(to: file, options: .atomic) }.value
                        errors[ref.id] = nil
                    } catch { errors[ref.id] = error.localizedDescription + (FileManager.default.fileExists(atPath: file.path) ? " (using previous copy)" : "") }
                }
                let text = await Task.detached { () -> String? in
                    guard let data = try? Data(contentsOf: file) else { return nil }
                    return String(decoding: data, as: UTF8.self)
                }.value
                dates[ref.id] = (try? file.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                if text == nil && errors[ref.id] == nil { errors[ref.id] = "Cannot read cached list" }
                if let text {
                    ids.append(ref.id)
                    sources.append((ref.name, text))
                }
            }
        }
        guard !rerun else { return }
        status = "Compiling…"
        let input = sources
        let result = await Task.detached(priority: .userInitiated) {
            let compiled = FilterCompiler.compile(input)
            return (compiled, FilterSet(data: compiled.data))
        }.value
        guard !rerun else { return }
        guard let set = result.1 else { status = "Compiled filter failed validation; previous filter kept."; return }
        do {
            try await Task.detached { try result.0.data.write(to: compiledURL, options: .atomic) }.value
        } catch { status = "Could not save filter: \(error.localizedDescription)"; return }
        settings.stats = Dictionary(zip(ids, result.0.stats), uniquingKeysWith: { _, last in last })
        settings.updated = dates
        settings.errors = errors
        if download && settings.enabled && errors.isEmpty { settings.lastUpdated = Date() }
        save()
        entries = set.entryCount
        let reloaded = await tunnel?.message(FilterStore.reloadMessage) != nil
        let base = settings.enabled ? "\(entries.formatted()) domains active" : "Filtering off"
        status = base + (reloaded ? " · VPN reloaded" : " · applies when the VPN starts") + (errors.isEmpty ? "" : " · \(errors.count) download problem(s)")
    }

    @Published var recording = FilterStore.recording
    @Published var recentError = false
    private var revision = 0

    func discardRecent() {
        revision += 1
        recent = []
        recentError = false
    }

    func loadRecent() async {
        guard recording else { discardRecent(); return }
        revision += 1
        let request = revision
        let data = await tunnel?.message(FilterStore.recentMessage)
        guard request == revision, !Task.isCancelled else { return }
        guard let data, let rows = try? JSONDecoder().decode([[String: String]].self, from: data) else {
            recent = []; recentError = true; return
        }
        recentError = false
        recent = rows.map(RecentQuery.init)
    }
}

struct FiltersView: View {
    @EnvironmentObject var model: TunnelModel
    @State private var pauseError = false
    @State private var changing = false
    @EnvironmentObject var filters: FilterModel
    var body: some View {
        Form {
            Section {
                Toggle("Filtering", isOn: Binding(get: { filters.settings.enabled }, set: { filters.setMaster($0) }))
                if filters.working { ProgressView(filters.status) } else if !filters.status.isEmpty { Text(filters.status).font(.footnote) }
                LabeledContent("Domains in filter", value: filters.entries.formatted())
                if let date = filters.settings.lastUpdated { LabeledContent("Lists updated", value: date.formatted(.relative(presentation: .named))) }
                if model.status == .active {
                    let end = model.activity?.pausedUntil
                    if let end { Text("Paused until \(end.formatted(date: .omitted, time: .standard)) or tunnel restart").font(.footnote) }
                    if filters.settings.enabled || end != nil {
                        Button(end == nil ? "Pause filtering for 5 minutes" : "Resume filtering") {
                            changing = true
                            Task {
                                pauseError = !(await model.refreshActivity(end == nil ? "pauseFilters" : "resumeFilters"))
                                changing = false
                            }
                        }.disabled(changing || filters.working)
                    }
                    if pauseError { Text("Could not confirm filter state").foregroundStyle(.orange) }
                }
                NavigationLink("Check domain") { DomainCheckView() }.disabled(filters.working || !filters.settings.enabled)
                Button("Update lists now") { Task { await filters.apply(download: true) } }.disabled(filters.working)
            } footer: { Text("Blocked names get 0.0.0.0 / :: (no data for other types), like AdGuard Home's default mode.") }
            Section("Active lists") {
                if filters.settings.lists.isEmpty { Text("None. Browse the catalogue or add a URL.").foregroundStyle(.secondary) }
                ForEach(filters.settings.lists) { ref in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(ref.name)
                        if let date = filters.settings.updated?[ref.id] {
                            let stale = Date().timeIntervalSince(date) >= 7 * 86400
                            Text((stale ? "Over a week old · " : "Updated ") + date.formatted(.relative(presentation: .named)))
                                .font(.caption).foregroundStyle(stale ? Color.orange : Color.secondary)
                        }
                        if let s = filters.settings.stats[ref.id] {
                            Text("\(s.rules.formatted()) rules" + (s.unsupported > 0 ? " · \(s.unsupported) unsupported skipped" : "")).font(.caption).foregroundStyle(.secondary)
                        }
                        if let e = filters.settings.errors[ref.id] { Text(e).font(.caption).foregroundStyle(.red) }
                    }
                    .swipeActions { Button("Remove", role: .destructive) { filters.remove(ref) } }
                }
            }
            Section {
                NavigationLink("Browse catalogue") { CatalogueView() }
                NavigationLink("Add list by URL") { AddListView() }
                NavigationLink("Custom rules") { RulesView() }
            }
        }
        .navigationTitle("Filters")
        .task(id: model.status) {
            while model.status == .active, !Task.isCancelled {
                if !changing { await model.refreshActivity() }
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }
}

struct CatalogueView: View {
    @EnvironmentObject var filters: FilterModel
    @State private var search = ""
    var body: some View {
        List {
            if let c = filters.catalogue {
                ForEach(c.groups.sorted { $0.displayNumber < $1.displayNumber }, id: \.groupId) { g in
                    let items = c.filters.filter { $0.groupId == g.groupId && $0.deprecated != true &&
                        (search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) || ($0.description ?? "").localizedCaseInsensitiveContains(search)) }
                    if !items.isEmpty {
                        Section(g.groupName) {
                            ForEach(items) { e in
                                Toggle(isOn: Binding(get: { filters.isEnabled(e) }, set: { filters.setEnabled(e, $0) })) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(e.name)
                                        if let d = e.description { Text(d).font(.caption).foregroundStyle(.secondary).lineLimit(3) }
                                        if let h = e.homepage, let u = URL(string: h) { Link("Homepage", destination: u).font(.caption) }
                                    }
                                }.disabled(filters.working)
                            }
                        }
                    }
                }
            } else { ProgressView("Loading catalogue…") }
        }
        .searchable(text: $search)
        .navigationTitle("Catalogue")
        .task { await filters.refreshCatalogue() }
        .refreshable { await filters.refreshCatalogue() }
    }
}

struct AddListView: View {
    @EnvironmentObject var filters: FilterModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var url = ""
    @State private var error: String?
    var body: some View {
        Form {
            Section {
                TextField("Name (optional)", text: $name)
                TextField("https://…", text: $url).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                if let error { Text(error).foregroundStyle(.red) }
                Button("Add and enable") { error = filters.addURL(name: name, url: url); if error == nil { dismiss() } }.disabled(url.isEmpty)
            } footer: { Text("Any Pi-hole adlist or AdGuard Home blocklist: hosts files, plain domain lists or adblock-style rules. Regex, $client/$dnstype/$dnsrewrite and IP rewrites are skipped and counted.") }
        }.navigationTitle("Add list")
    }
}

struct RulesView: View {
    @EnvironmentObject var filters: FilterModel
    @State private var text = ""
    @State private var loaded = false
    var body: some View {
        Form {
            Section {
                TextEditor(text: $text).font(.system(.footnote, design: .monospaced)).frame(minHeight: 260)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                Button("Save and apply") { filters.saveRules(text) }.disabled(filters.working || text == filters.settings.customRules)
            } footer: {
                Text("""
                ||example.com^          block domain and subdomains
                example.com             block exact name
                @@||example.com^        allow (overrides lists)
                ||example.com^$important  block even if allowed
                ||ads-*.example.com^    wildcard
                ! comment
                """).font(.system(.caption, design: .monospaced))
            }
        }
        .navigationTitle("Custom rules")
        .onAppear { if !loaded { text = filters.settings.customRules; loaded = true } }
    }
}

struct RecentView: View {
    @EnvironmentObject var filters: FilterModel
    @EnvironmentObject var model: TunnelModel
    @State private var search = ""
    @State private var scope = Scope.all
    enum Scope: String, CaseIterable { case all = "All", blocked = "Blocked", failed = "Failed", slow = "Slow" }

    private var results: [RecentQuery] {
        let term = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return filters.recent.filter { q in
            guard term.isEmpty || q.name.localizedCaseInsensitiveContains(term) else { return false }
            switch scope {
            case .all: return true
            case .blocked: return q.decision == "block"
            case .failed: return q.failed
            case .slow: return q.slow
            }
        }
    }

    var body: some View {
        let matches = results
        List {
            if !filters.recording {
                Text("Recording is off. Turn it on in Settings → Privacy.")
            } else if filters.recentError {
                Text("Couldn’t load queries. Check that Local DNS is active and pull to refresh.")
            } else if filters.recent.isEmpty {
                Text("No queries yet. Pull to refresh.")
            } else {
                Picker("Show queries", selection: $scope) {
                    ForEach(Scope.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.pickerStyle(.segmented)
                if scope == .slow { Text("Answers that took at least one second").font(.footnote) }
                if matches.isEmpty { Text("No matching queries").foregroundStyle(.secondary) }
            }
            ForEach(matches) { q in
                NavigationLink {
                    Form {
                        Section("Query") {
                            Text(q.name).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            if let date = q.timestamp {
                                LabeledContent("Timestamp", value: date.formatted(date: .abbreviated, time: .standard))
                            }
                            LabeledContent("Record type", value: q.typeLabel)
                            if let transport = q.transport { LabeledContent("Transport", value: transport) }
                            LabeledContent("Filter", value: q.filterLabel)
                            if let list = q.list { LabeledContent("Rule source", value: list) }
                        }
                        Section("DNS response") {
                            LabeledContent("Outcome", value: q.outcome)
                            if let rcode = q.rcode { LabeledContent("Response code", value: rcode) }
                            if let duration = q.duration { LabeledContent("Elapsed", value: duration) }
                            if let delivery = q.delivery { LabeledContent("Reply handoff", value: delivery) }
                            if let records = q.records, !records.isEmpty {
                                Text(records).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                            }
                        }
                    }.navigationTitle("Query details")
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(q.name).font(.system(.body, design: .monospaced))
                        Text("\(q.timeLabel) · \(q.typeLabel) · \(q.outcome)").font(.caption)
                            .foregroundColor(q.decision == "block" ? .red : q.failed ? .orange : .secondary)
                    }
                }
                .contextMenu {
                    Button("Copy domain", systemImage: "doc.on.doc") { UIPasteboard.general.string = q.name }
                    Divider()
                    Button("Block domain", systemImage: "nosign") { filters.addRule(name: q.name, allow: false) }
                    Button("Allow domain", systemImage: "checkmark.circle") { filters.addRule(name: q.name, allow: true) }
                }
                .swipeActions(edge: .trailing) { Button("Block") { filters.addRule(name: q.name, allow: false) }.tint(.red) }
                .swipeActions(edge: .leading) { Button("Allow") { filters.addRule(name: q.name, allow: true) }.tint(.green) }
            }
        }
        .navigationTitle("Recent queries")
        .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search domains")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .task(id: model.status) { await filters.loadRecent() }
        .refreshable { await filters.loadRecent() }
    }
}

private struct DomainCheckView: View {
    @State private var domain = ""
    @State private var result = ""
    @State private var checking = false

    var body: some View {
        Form {
            Section {
                TextField("example.org", text: $domain)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .disabled(checking)
                    .onChange(of: domain) { result = "" }
                    .onSubmit { check() }
                Button("Check domain") { check() }.disabled(checking)
                if checking { ProgressView() }
                if !result.isEmpty { Text(result).textSelection(.enabled) }
            } footer: {
                Text("Checks saved rules locally, even while filtering is paused. No DNS request is sent.")
            }
        }
        .navigationTitle("Check domain")
    }

    private func check() {
        guard !checking else { return }
        let input = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let name = FilterParser.normalize(input, wildcard: false),
              !name.hasSuffix("."), !FilterParser.isIPv4(name),
              name.split(separator: ".").allSatisfy({ $0.count <= 63 }) else {
            result = "Enter a domain without a scheme or path. Use Punycode for international names."
            return
        }
        checking = true
        result = ""
        Task {
            result = await Task.detached {
                guard let url = FilterStore.compiled, let set = FilterSet(contentsOf: url) else {
                    return "No compiled filter available"
                }
                var rule = ""
                let decision = set.decide(name) { rule = $0 }
                switch decision {
                case .pass: return "Allowed · No matching rule"
                case .allow(let list): return "Allowed by \(list)\n\(rule)"
                case .block(let list): return "Blocked by \(list)\n\(rule)"
                }
            }.value
            checking = false
        }
    }
}
