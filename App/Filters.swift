import SwiftUI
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
    var stats: [String: FilterListStats] = [:]
    var errors: [String: String] = [:]
}

struct RecentQuery: Identifiable, Hashable {
    let id = UUID(); let name: String, type: String, decision: String, list: String?
}

@MainActor
final class FilterModel: ObservableObject {
    static let catalogueURL = URL(string: "https://adguardteam.github.io/HostlistsRegistry/assets/filters.json")!
    static let customName = "Custom rules"
    static let maxListBytes = 50 << 20

    @Published var settings = FilterSettings()
    @Published var catalogue: Catalogue?
    @Published var status = ""
    @Published var working = false
    @Published var entries = 0
    @Published var recent: [RecentQuery] = []
    weak var tunnel: TunnelModel?
    private var rerun = false

    private var settingsURL: URL? { FilterStore.container?.appendingPathComponent("filter-settings.json") }
    private var catalogueCache: URL? { FilterStore.container?.appendingPathComponent("catalogue.json") }

    init() {
        if let url = settingsURL, let data = try? Data(contentsOf: url), let s = try? JSONDecoder().decode(FilterSettings.self, from: data) { settings = s }
        if let url = catalogueCache, let data = try? Data(contentsOf: url) { catalogue = try? JSONDecoder().decode(Catalogue.self, from: data) }
        if let url = FilterStore.compiled { entries = FilterSet(contentsOf: url)?.entryCount ?? 0 }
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
        save(); Task { await apply(download: on) }
    }

    func addURL(name: String, url: String) -> String? {
        guard let u = URL(string: url.trimmingCharacters(in: .whitespaces)), u.scheme == "https", u.host != nil else { return "Use an https:// list URL." }
        let title = name.trimmingCharacters(in: .whitespaces).isEmpty ? (u.host ?? url) : name
        settings.lists.append(FilterListRef(id: "url-\(UUID().uuidString)", name: title, url: u.absoluteString))
        save(); Task { await apply(download: true) }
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

    private func fetch(_ url: URL) async throws -> Data {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
        request.setValue("PocketUnbound", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "Filters", code: 1, userInfo: [NSLocalizedDescriptionKey: "HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)"])
        }
        guard data.count <= Self.maxListBytes else {
            throw NSError(domain: "Filters", code: 2, userInfo: [NSLocalizedDescriptionKey: "List larger than 50 MB"])
        }
        return data
    }

    /// Downloads (optionally), compiles and hands the result to the running VPN. Calls made while busy coalesce.
    func apply(download: Bool) async {
        if working { rerun = true; return }
        working = true
        defer { working = false }
        repeat {
            rerun = false
            await applyOnce(download: download)
        } while rerun
    }

    private func applyOnce(download: Bool) async {
        guard let compiledURL = FilterStore.compiled, let cache = listCache else { status = "App Group unavailable"; return }
        var errors: [String: String] = [:]
        var sources: [(name: String, text: String)] = []
        if settings.enabled {
            if !settings.customRules.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { sources.append((Self.customName, settings.customRules)) }
            for ref in settings.lists {
                let file = cache.appendingPathComponent(ref.id + ".txt")
                if download || !FileManager.default.fileExists(atPath: file.path) {
                    status = "Downloading \(ref.name)…"
                    do {
                        guard let url = URL(string: ref.url) else { throw URLError(.badURL) }
                        try await fetch(url).write(to: file, options: .atomic)
                    } catch { errors[ref.name] = error.localizedDescription + (FileManager.default.fileExists(atPath: file.path) ? " (using previous copy)" : "") }
                }
                if let data = try? Data(contentsOf: file) {
                    sources.append((ref.name, String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)))
                }
            }
        }
        status = "Compiling…"
        let input = sources
        let result = await Task.detached(priority: .userInitiated) { FilterCompiler.compile(input) }.value
        guard let set = FilterSet(data: result.data) else { status = "Compiled filter failed validation; previous filter kept."; return }
        do { try result.data.write(to: compiledURL, options: .atomic) } catch { status = "Could not save filter: \(error.localizedDescription)"; return }
        settings.stats = Dictionary(uniqueKeysWithValues: zip(sources.map(\.name), result.stats))
        settings.errors = errors
        if download { settings.lastUpdated = Date() }
        save()
        entries = set.entryCount
        let reloaded = await tunnel?.message(FilterStore.reloadMessage) != nil
        let base = settings.enabled ? "\(entries.formatted()) domains active" : "Filtering off"
        status = base + (reloaded ? " · VPN reloaded" : " · applies when the VPN starts") + (errors.isEmpty ? "" : " · \(errors.count) download problem(s)")
    }

    func loadRecent() async {
        guard let data = await tunnel?.message(FilterStore.recentMessage),
              let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: String]] else {
            recent = []; status = "Recent queries need the VPN running."; return
        }
        recent = rows.map { RecentQuery(name: $0["name"] ?? "?", type: $0["type"] ?? "?", decision: $0["decision"] ?? "pass", list: $0["list"]) }
    }
}

struct FiltersView: View {
    @EnvironmentObject var filters: FilterModel
    var body: some View {
        Form {
            Section {
                Toggle("Filtering", isOn: Binding(get: { filters.settings.enabled }, set: { filters.setMaster($0) }))
                if filters.working { ProgressView(filters.status) } else if !filters.status.isEmpty { Text(filters.status).font(.footnote) }
                LabeledContent("Domains in filter", value: filters.entries.formatted())
                if let date = filters.settings.lastUpdated { LabeledContent("Lists updated", value: date.formatted(.relative(presentation: .named))) }
                Button("Update lists now") { Task { await filters.apply(download: true) } }.disabled(filters.working)
            } footer: { Text("Blocked names get 0.0.0.0 / :: (no data for other types), like AdGuard Home's default mode.") }
            Section("Active lists") {
                if filters.settings.lists.isEmpty { Text("None. Browse the catalogue or add a URL.").foregroundStyle(.secondary) }
                ForEach(filters.settings.lists) { ref in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(ref.name)
                        if let s = filters.settings.stats[ref.name] {
                            Text("\(s.rules.formatted()) rules" + (s.unsupported > 0 ? " · \(s.unsupported) unsupported skipped" : "")).font(.caption).foregroundStyle(.secondary)
                        }
                        if let e = filters.settings.errors[ref.name] { Text(e).font(.caption).foregroundStyle(.red) }
                    }
                    .swipeActions { Button("Remove", role: .destructive) { filters.remove(ref) } }
                }
            }
            Section {
                NavigationLink("Browse catalogue") { CatalogueView() }
                NavigationLink("Add list by URL") { AddListView() }
                NavigationLink("Custom rules") { RulesView() }
                NavigationLink("Recent queries") { RecentView() }
            }
        }
        .navigationTitle("Filters")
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
    var body: some View {
        List {
            if filters.recent.isEmpty { Text("No queries yet. Needs the VPN running; kept in memory only, last 200.").foregroundStyle(.secondary) }
            ForEach(filters.recent) { q in
                VStack(alignment: .leading, spacing: 2) {
                    Text(q.name).font(.system(.body, design: .monospaced)).foregroundStyle(q.decision == "block" ? .red : q.decision == "allow" ? .green : .primary)
                    Text("type \(q.type) · \(q.decision)" + (q.list.map { " · \($0)" } ?? "")).font(.caption).foregroundStyle(.secondary)
                }
                .swipeActions(edge: .trailing) { Button("Block") { filters.addRule(name: q.name, allow: false) }.tint(.red) }
                .swipeActions(edge: .leading) { Button("Allow") { filters.addRule(name: q.name, allow: true) }.tint(.green) }
            }
        }
        .navigationTitle("Recent queries")
        .task { await filters.loadRecent() }
        .refreshable { await filters.loadRecent() }
    }
}
