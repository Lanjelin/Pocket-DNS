@preconcurrency import NetworkExtension
import Foundation
import Darwin

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let state = DispatchQueue(label: "local.pocketdns.tunnel")
    private var resolver: Resolver?
    private var running = false
    private var tcpTimer: DispatchSourceTimer?
    private var tcpTimerFast = false
    private var tcpAccepted: UInt64 = 0
    private var generation: UInt64 = 0
    private var accepted: UInt64 = 0
    private var rejected: UInt64 = 0
    private var rejectionReasons: [String: UInt64] = [:]
    private func reject(_ reason: String) {
        rejected &+= 1; rejectionReasons[reason, default: 0] &+= 1
    }
    private var failures: UInt64 = 0
    private var filter: FilterSet?
    private var filterError = ""
    private var blocked: UInt64 = 0
    /// Last queries, memory only; never written to disk. Shown when the app asks.
    private struct Recent {
        let row: [String: String]
        let question: DNSQuestion
        let wire: Data
        let elapsed: Double
        let timedOut: Bool

        func formatted() -> [String: String] {
            let summary = DNSReplySummary(wire, question: question)
            var entry = row
            entry["outcome"] = row["decision"] == "block" ? "Blocked" : timedOut ? "Timed out" : summary.outcome
            if row["oversized"] != nil && summary.code == "NOERROR" { entry["outcome"] = "Large reply" }
            entry["rcode"] = summary.code
            entry["records"] = row["oversized"] != nil ? "Large response: records omitted" : summary.records.joined(separator: "\n")
            entry["duration"] = String(format: "%.1f ms", elapsed)
            return entry
        }
    }
    private var recent = Array<Recent?>(repeating: nil, count: FilterStore.recentLimit)
    private var recording = false
    private var nextRecent = 0
    private let formatting = DispatchQueue(label: "local.pocketdns.recent", qos: .utility)
    /// Hourly counts only; flushed to the App Group at most once a minute while queries arrive.
    private var health = DNSHealth()
    private var pauseEnd: Date?
    private var paused: Bool { (pauseEnd ?? .distantPast) > Date() }
    private var stats = QueryStats()
    private var statsFlushPending = false

    private func flushStats() {
        statsFlushPending = false
        QueryStatsStore.write(stats)
    }

    // State queue only. Keep at most one short-lived trace, scoped to the requested hostname.
    private struct LookupTrace {
        let id: UUID
        let host: String
        let started = ProcessInfo.processInfo.systemUptime
        var lines: [String] = []
        var omitted = 0
        var attempts: [String: Int] = [:]

        mutating func append(_ message: String) {
            guard lines.count < 120 else { omitted += 1; return }
            let ms = (ProcessInfo.processInfo.systemUptime - started) * 1000
            lines.append(String(format: "+%.1f ms ", ms) + message)
        }
    }
    private var trace: LookupTrace?

    private func loadFilter() {
        guard let url = FilterStore.compiled else { filter = nil; filterError = "App Group unavailable"; return }
        if !FileManager.default.fileExists(atPath: url.path) { filter = nil; filterError = "No filter compiled"; return }
        if let set = FilterSet(contentsOf: url) { filter = set; filterError = "" }
        else { filter = nil; filterError = "Compiled filter rejected; filtering off" }
    }

    /// Returns a synthesized block, or nil to resolve normally.
    private func filtered(_ q: DNSQuestion, transport: String) -> (Data?, [String: String]) {
        let decision: FilterSet.Decision = paused ? .pass : (filter?.decide(q.name) ?? .pass)
        var entry = ["name": q.name, "type": String(q.type), "decision": "pass",
                     "timestamp": String(Date().timeIntervalSince1970), "transport": transport]
        if let active = trace, q.name.lowercased() == active.host {
            let key = "\(transport)/\(q.type)"
            let attempt = (active.attempts[key] ?? 0) + 1
            let sequence = String(accepted)
            trace?.attempts[key] = attempt
            trace?.append("#\(sequence) request \(transport) TYPE\(q.type), occurrence \(attempt)")
            entry["traceID"] = active.id.uuidString
            entry["traceSequence"] = sequence
        }
        switch decision {
        case .block(let list): entry["decision"] = "block"; entry["list"] = list
        case .allow(let list): entry["decision"] = "allow"; entry["list"] = list
        case .pass: break
        }
        if case .block = decision { blocked &+= 1; return (q.blocked(), entry) }
        return (nil, entry)
    }

    private func record(_ row: [String: String], question: DNSQuestion, wire: Data,
                        started: TimeInterval, timedOut: Bool = false, failed: Bool = false, bogus: Bool = false, secure: Bool = false,
                        acceptedForDelivery: Bool? = nil) {
        let elapsed = (ProcessInfo.processInfo.systemUptime - started) * 1000
        let rcode: UInt8? = wire.count >= 4 ? wire[wire.startIndex + 3] & 0x0f : nil
        let outcome = QueryStats.outcome(blocked: row["decision"] == "block", timedOut: timedOut, bogus: bogus,
                                         error: failed, rcode: rcode,
                                         truncated: wire.count >= 4 && wire[wire.startIndex + 2] & 2 != 0)
        health.observe(outcome, name: question.name, now: Date().timeIntervalSinceReferenceDate)
        stats.record(outcome: outcome, secure: secure, latencyMs: elapsed)
        if !statsFlushPending {
            statsFlushPending = true
            state.asyncAfter(deadline: .now() + 60) { if self.statsFlushPending { self.flushStats() } }
        }
        var entry = row
        if let acceptedForDelivery { entry["delivery"] = acceptedForDelivery ? "Accepted by tunnel interface" : "Rejected by tunnel interface" }
        if let active = trace, entry.removeValue(forKey: "traceID") == active.id.uuidString,
           let sequence = entry.removeValue(forKey: "traceSequence") {
            let summary = DNSReplySummary(wire, question: question)
            entry["outcome"] = row["decision"] == "block" ? "Blocked" : timedOut ? "Timed out" : summary.outcome
            let handoff = entry["delivery"] ?? "submitted to TCP stack"
            trace?.append("#\(sequence) reply \(entry["outcome"] ?? "?"), \(summary.code), \(handoff)")
        }
        guard recording else { return }
        if [.failed, .timedOut, .bogus].contains(outcome) { entry["failed"] = "1" }
        if outcome == .answered && elapsed >= QueryStats.slowMs { entry["slow"] = "1" }
        entry.removeValue(forKey: "traceID")
        entry.removeValue(forKey: "traceSequence")
        // Retain at most 2 MiB of wire data. Keep the header and question for larger responses.
        let retained = wire.count > 4096 ? Data(Array(wire.prefix(min(question.questionEnd, 4096)))) : wire
        if wire.count > 4096 { entry["oversized"] = "1" }
        recent[nextRecent] = Recent(row: entry, question: question, wire: retained, elapsed: elapsed, timedOut: timedOut)
        nextRecent = (nextRecent + 1) % recent.count
    }

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let engine = Resolver { [weak self] kind, trigger in
            guard let self else { return }
            self.state.async {
                guard self.running else { return }
                StabilityLog.record(kind, trigger: trigger)
            }
        }
        state.sync { loadFilter(); stats = QueryStatsStore.read() }
        do { try engine.start() } catch {
            state.sync { StabilityLog.record(.startFailed) }
            completionHandler(error); return
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        let v4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.252"])
        v4.includedRoutes = [NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255")]
        settings.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: ["fd71:706f:636b::2"], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route(destinationAddress: "fd71:706f:636b::1", networkPrefixLength: 128)]
        settings.ipv6Settings = v6
        let dns = NEDNSSettings(servers: ["198.18.0.1", "fd71:706f:636b::1"])
        dns.matchDomains = [""]; dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns; settings.mtu = 1280
        setTunnelNetworkSettings(settings) { error in
            self.state.async {
                if let error {
                    StabilityLog.record(.startFailed)
                    engine.stop(); completionHandler(error); return
                }
                self.recording = FilterStore.recording
                self.resolver = engine; self.running = true; self.generation &+= 1
                let pointer = Unmanaged.passUnretained(self).toOpaque()
                guard pt_start(pointer, { ctx, bytes, size, _ in
                    guard let ctx, let bytes else { return }
                    let owner = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
                    let data = Data(bytes: bytes, count: size)
                    owner.packetFlow.writePackets([data], withProtocols: [NSNumber(value: data.first! >> 4 == 6 ? AF_INET6 : AF_INET)])
                }, { ctx, token, bytes, size in
                    guard let ctx, let bytes else { return }
                    let owner = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
                    // Defer to avoid re-entering lwIP while a receive callback is active.
                    let data = Data(bytes: bytes, count: size)
                    let generation = owner.generation
                    owner.state.async { owner.resolveTCP(data, token: token, generation: generation) }
                }) == 0 else {
                    self.running = false; self.resolver = nil; engine.stop()
                    StabilityLog.record(.startFailed)
                    completionHandler(NSError(domain: "local.pocketdns.app.tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: "TCP stack failed to start"]))
                    return
                }
                let timer = DispatchSource.makeTimerSource(queue: self.state)
                // stopTunnel cancels the timer, releasing this handler and its reference.
                timer.setEventHandler { pt_tick(); self.scheduleTCPTimer() }
                self.tcpTimer = timer; self.tcpTimerFast = true; self.scheduleTCPTimer()
                timer.resume()
                StabilityLog.record(.started)
                self.readPackets(generation: self.generation)
                completionHandler(nil)
            }
        }
    }

    /// Active and TIME-WAIT connections need ticks; idle listeners do not.
    private func scheduleTCPTimer() {
        guard let timer = tcpTimer else { return }
        let busy = pt_busy() != 0
        guard busy != tcpTimerFast else { return }
        tcpTimerFast = busy
        if busy { timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250), leeway: .milliseconds(50)) }
        else { timer.schedule(deadline: .distantFuture) }
    }

    private func readPackets(generation: UInt64) {
        guard running, self.generation == generation else { return }
        packetFlow.readPackets { packets, _ in
            self.state.async {
                guard self.running, self.generation == generation else { return }
                for data in packets {
                    let b = [UInt8](data)
                    if (b.count >= 20 && b[0] >> 4 == 4 && b[9] == 6) || (b.count >= 40 && b[0] >> 4 == 6 && b[6] == 6) {
                        data.withUnsafeBytes { raw in pt_input(raw.bindMemory(to: UInt8.self).baseAddress, data.count) }
                        self.scheduleTCPTimer()
                        continue
                    }
                    guard let packet = UDPPacket(data) else {
                        self.reject("unsupportedOrMalformedIPUDP"); continue
                    }
                    let query: DNSQuestion
                    switch DNSQuestion.classify(packet.dns) {
                    case .query(let parsed): query = parsed
                    case .reply(let answer, let reason):
                        // Answer unsupported queries so the client doesn't wait for a timeout.
                        self.reject("udp." + reason)
                        self.packetFlow.writePackets([packet.reply(answer)], withProtocols: [NSNumber(value: packet.ipv6 ? AF_INET6 : AF_INET)])
                        continue
                    case .ignore(let reason):
                        self.reject("udp." + reason); continue
                    }
                    self.accepted &+= 1
                    let started = ProcessInfo.processInfo.systemUptime
                    let (blockedReply, entry) = self.filtered(query, transport: "UDP")
                    if let answer = blockedReply {
                        let accepted = self.packetFlow.writePackets([packet.reply(answer)], withProtocols: [NSNumber(value: packet.ipv6 ? AF_INET6 : AF_INET)])
                        self.record(entry, question: query, wire: answer, started: started, acceptedForDelivery: accepted)
                        continue
                    }
                    self.resolver?.resolve(query.name, type: query.type) { answer in
                        self.state.async {
                            guard self.running, self.generation == generation else { return }
                            if answer.error != 0 || answer.bogus { self.failures &+= 1 }
                            let dns = query.response(answer.wire, secure: answer.secure, bogus: answer.bogus, failed: answer.error != 0)
                            let accepted = self.packetFlow.writePackets([packet.reply(dns)], withProtocols: [NSNumber(value: packet.ipv6 ? AF_INET6 : AF_INET)])
                            self.record(entry, question: query, wire: dns, started: started, timedOut: answer.error == -102,
                                        failed: answer.error != 0, bogus: answer.bogus, secure: answer.secure, acceptedForDelivery: accepted)
                        }
                    }
                }
                self.readPackets(generation: generation)
            }
        }
    }

    private func resolveTCP(_ data: Data, token: UInt64, generation: UInt64) {
        guard running, self.generation == generation else { return }
        let question: DNSQuestion
        switch DNSQuestion.classify(data) {
        case .query(let parsed): question = parsed
        case .reply(let answer, let reason):
            reject("tcp." + reason)
            answer.withUnsafeBytes { pt_answer(token, $0.bindMemory(to: UInt8.self).baseAddress, answer.count) }
            return
        case .ignore(let reason):
            reject("tcp." + reason)
            // Close streams that carry no answerable query rather than leaving clients waiting.
            pt_answer(token, nil, 0)
            return
        }
        accepted &+= 1; tcpAccepted &+= 1
        let started = ProcessInfo.processInfo.systemUptime
        let (blockedReply, entry) = filtered(question, transport: "TCP")
        if let answer = blockedReply {
            record(entry, question: question, wire: answer, started: started)
            answer.withUnsafeBytes { pt_answer(token, $0.bindMemory(to: UInt8.self).baseAddress, answer.count) }
            return
        }
        resolver?.resolve(question.name, type: question.type) { answer in
            self.state.async {
                guard self.running, self.generation == generation else { return }
                if answer.error != 0 || answer.bogus { self.failures &+= 1 }
                let wire = question.response(answer.wire, secure: answer.secure, bogus: answer.bogus, failed: answer.error != 0, tcp: true)
                wire.withUnsafeBytes { pt_answer(token, $0.bindMemory(to: UInt8.self).baseAddress, wire.count) }
                self.record(entry, question: question, wire: wire, started: started, timedOut: answer.error == -102,
                            failed: answer.error != 0, bogus: answer.bogus, secure: answer.secure)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        state.async {
            self.trace = nil
            self.recent = Array(repeating: nil, count: FilterStore.recentLimit); self.nextRecent = 0
            self.running = false; self.generation &+= 1
            StabilityLog.record(.stopped, stopReason: reason.rawValue)
            self.flushStats()
            self.tcpTimer?.cancel(); self.tcpTimer = nil; self.tcpTimerFast = false; pt_stop()
            let engine = self.resolver; self.resolver = nil
            if let engine { engine.stop(completion: completionHandler) } else { completionHandler() }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        state.async {
            let command = String(decoding: messageData, as: UTF8.self)
            let parts = command.split(separator: " ", maxSplits: 2)
            if parts.first == "lookup-trace-start" || parts.first == "lookup-trace-stop" {
                guard self.running, parts.count >= 2, let id = UUID(uuidString: String(parts[1])) else {
                    completionHandler?(nil); return
                }
                if parts[0] == "lookup-trace-start", parts.count == 3, parts[2].utf8.count <= 253 {
                    let host = parts[2].lowercased()
                    self.trace = LookupTrace(id: id, host: host.hasSuffix(".") ? host : host + ".")
                    self.state.asyncAfter(deadline: .now() + 120) {
                        if self.trace?.id == id { self.trace = nil }
                    }
                    completionHandler?(Data("ready".utf8))
                } else if parts[0] == "lookup-trace-stop", let trace = self.trace, trace.id == id {
                    self.trace = nil
                    var lines = trace.lines
                    if lines.isEmpty { lines.append("No matching DNS requests reached the tunnel.") }
                    if trace.omitted > 0 { lines.append("\(trace.omitted) additional events omitted.") }
                    completionHandler?(Data(lines.joined(separator: "\n").utf8))
                } else { completionHandler?(nil) }
                return
            }
            if [FilterStore.enableRecent, FilterStore.disableRecent, FilterStore.clearRecent].contains(command) {
                if command != FilterStore.clearRecent {
                    let enabled = command == FilterStore.enableRecent
                    guard FilterStore.setRecording(enabled) else { completionHandler?(nil); return }
                    self.recording = enabled
                }
                if !self.recording || command == FilterStore.clearRecent {
                    self.recent = Array(repeating: nil, count: FilterStore.recentLimit)
                    self.nextRecent = 0
                }
                completionHandler?(Data("ok".utf8))
                return
            }
            if command == FilterStore.recentMessage {
                let snapshot = self.recent.compactMap { $0 }
                self.formatting.async {
                    let sorted = snapshot.sorted { ($0.row["timestamp"] ?? "") > ($1.row["timestamp"] ?? "") }
                    completionHandler?(try? JSONSerialization.data(withJSONObject: sorted.map { $0.formatted() }))
                }
                return
            }
            if ["activity", "pauseFilters", "resumeFilters"].contains(command) {
                if command == "pauseFilters" { self.pauseEnd = Date().addingTimeInterval(300) }
                if command == "resumeFilters" { self.pauseEnd = nil }
                let activity = TunnelActivity(limited: self.health.limited, pausedUntil: self.paused ? self.pauseEnd : nil)
                completionHandler?(try? JSONEncoder().encode(activity))
                return
            }
            if command == FilterStore.statsMessage {
                completionHandler?(try? JSONEncoder().encode(self.stats))
                return
            }
            if command == FilterStore.resetStatsMessage {
                guard QueryStatsStore.clear() else { completionHandler?(nil); return }
                self.stats = QueryStats()
                self.statsFlushPending = false
                completionHandler?(Data("ok".utf8))
                return
            }
            if command == FilterStore.reloadMessage { self.loadFilter() }
            let status: [String: Any] = ["blocked": self.blocked, "filterEntries": self.filter?.entryCount ?? 0,
                                       "filterLists": self.filter?.lists ?? [], "filterError": self.filterError,
                                       "accepted": self.accepted, "rejected": self.rejected, "rejectionReasons": self.rejectionReasons, "failures": self.failures,
                                       "unbound": self.resolver?.version ?? "stopped", "tcpAccepted": self.tcpAccepted, "transport": "UDP + TCP; network-aware egress"]
            if let engine = self.resolver {
                engine.diagnostics { network in
                    let merged = status.merging(network) { _, new in new }
                    completionHandler?(try? JSONSerialization.data(withJSONObject: merged, options: [.sortedKeys]))
                }
            } else {
                completionHandler?(try? JSONSerialization.data(withJSONObject: status, options: [.sortedKeys]))
            }
        }
    }
}
