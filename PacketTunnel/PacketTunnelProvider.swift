@preconcurrency import NetworkExtension
import Foundation
import Darwin

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let state = DispatchQueue(label: "local.pocketdns.tunnel")
    private var resolver: Resolver?
    private var running = false
    private var tcpTimer: DispatchSourceTimer?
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
    private var recent: [[String: String]] = []

    private func loadFilter() {
        guard let url = FilterStore.compiled else { filter = nil; filterError = "App Group unavailable"; return }
        if !FileManager.default.fileExists(atPath: url.path) { filter = nil; filterError = "No filter compiled"; return }
        if let set = FilterSet(contentsOf: url) { filter = set; filterError = "" }
        else { filter = nil; filterError = "Compiled filter rejected; filtering off" }
    }

    /// Returns a synthesized blocked answer, or nil to resolve normally.
    private func filtered(_ q: DNSQuestion) -> Data? {
        let decision = filter?.decide(q.name) ?? .pass
        var entry = ["name": q.name, "type": String(q.type), "decision": "pass"]
        switch decision {
        case .block(let list): entry["decision"] = "block"; entry["list"] = list
        case .allow(let list): entry["decision"] = "allow"; entry["list"] = list
        case .pass: break
        }
        recent.append(entry); if recent.count > 200 { recent.removeFirst(recent.count - 200) }
        if case .block = decision { blocked &+= 1; return q.blocked() }
        return nil
    }

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let engine = Resolver { [weak self] kind, trigger in
            guard let self else { return }
            self.state.async {
                guard self.running else { return }
                StabilityLog.record(kind, trigger: trigger)
            }
        }
        state.sync { loadFilter() }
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
                timer.schedule(deadline: .now(), repeating: .milliseconds(250))
                timer.setEventHandler { pt_tick() }; self.tcpTimer = timer; timer.resume()
                StabilityLog.record(.started)
                self.readPackets(generation: self.generation)
                completionHandler(nil)
            }
        }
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
                        continue
                    }
                    guard let packet = UDPPacket(data) else {
                        self.reject("unsupportedOrMalformedIPUDP"); continue
                    }
                    guard let query = DNSQuestion(packet.dns) else {
                        self.reject("unsupportedOrMalformedUDPDNS"); continue
                    }
                    self.accepted &+= 1
                    if let answer = self.filtered(query) {
                        self.packetFlow.writePackets([packet.reply(answer)], withProtocols: [NSNumber(value: packet.ipv6 ? AF_INET6 : AF_INET)])
                        continue
                    }
                    self.resolver?.resolve(query.name, type: query.type) { answer in
                        self.state.async {
                            guard self.running, self.generation == generation else { return }
                            if answer.error != 0 || answer.bogus { self.failures &+= 1 }
                            let dns = query.response(answer.wire, secure: answer.secure, bogus: answer.bogus, failed: answer.error != 0)
                            self.packetFlow.writePackets([packet.reply(dns)], withProtocols: [NSNumber(value: packet.ipv6 ? AF_INET6 : AF_INET)])
                        }
                    }
                }
                self.readPackets(generation: generation)
            }
        }
    }

    private func resolveTCP(_ data: Data, token: UInt64, generation: UInt64) {
        guard running, self.generation == generation else { return }
        guard let question = DNSQuestion(data) else {
            reject("unsupportedOrMalformedTCPDNS")
            // Close invalid streams rather than leaving clients waiting indefinitely.
            pt_answer(token, nil, 0)
            return
        }
        accepted &+= 1; tcpAccepted &+= 1
        if let answer = filtered(question) {
            answer.withUnsafeBytes { pt_answer(token, $0.bindMemory(to: UInt8.self).baseAddress, answer.count) }
            return
        }
        resolver?.resolve(question.name, type: question.type) { answer in
            self.state.async {
                guard self.running, self.generation == generation else { return }
                if answer.error != 0 || answer.bogus { self.failures &+= 1 }
                let wire = question.response(answer.wire, secure: answer.secure, bogus: answer.bogus, failed: answer.error != 0, tcp: true)
                wire.withUnsafeBytes { pt_answer(token, $0.bindMemory(to: UInt8.self).baseAddress, wire.count) }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        state.async {
            self.running = false; self.generation &+= 1
            StabilityLog.record(.stopped, stopReason: reason.rawValue)
            self.tcpTimer?.cancel(); self.tcpTimer = nil; pt_stop()
            let engine = self.resolver; self.resolver = nil
            if let engine { engine.stop(completion: completionHandler) } else { completionHandler() }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        state.async {
            let command = String(decoding: messageData, as: UTF8.self)
            if command == FilterStore.recentMessage {
                completionHandler?(try? JSONSerialization.data(withJSONObject: Array(self.recent.reversed()), options: []))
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
