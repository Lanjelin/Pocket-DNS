import Foundation
import Network

struct ResolverAnswer {
    let wire: Data
    let secure: Bool
    let bogus: Bool
    let error: Int32
}

/// All Unbound calls, monitor updates and callbacks share one serial queue.
final class Resolver: @unchecked Sendable {
    private let queue = DispatchQueue(label: "local.pocketdns.unbound")
    private let discoveryQueue = DispatchQueue(label: "local.pocketdns.nat64")
    private var context: OpaquePointer?
    private var readSource: DispatchSourceRead?
    private var deadlineTimer: DispatchSourceTimer?
    private var monitor: NWPathMonitor?
    private var pathRevision: UInt64 = 0
    private var ipv6Probe: IPv6Probe?
    private var ipv6Health = "not probed"
    private var fallbackScheduled = false
    private var watchdog = ResolverWatchdog()
    private var recoveryPending = false
    private var awaitingUsableReply: StabilityEvent.Trigger?
    private let onEvent: ((StabilityEvent.Kind, StabilityEvent.Trigger?) -> Void)?

    init(onEvent: ((StabilityEvent.Kind, StabilityEvent.Trigger?) -> Void)? = nil) {
        self.onEvent = onEvent
    }
    private var started = false
    private var replacing = false
    private var anchors = ""
    private var policy: EgressPolicy = .ipv4
    private var usable = true
    private var networkDetail = "Awaiting network path; IPv4 bootstrap"
    private var nextToken: UInt64 = 0
    private struct Request {
        let name: String
        let type: UInt16
        let completion: (ResolverAnswer) -> Void
        let accepted = ProcessInfo.processInfo.systemUptime
    }
    /// Submitted to the current libunbound context; never more than `capacity`.
    private var requests: [UInt64: Request] = [:]
    /// Waiting for a free slot, oldest first. Bursts queue here instead of failing.
    private var backlog: [(token: UInt64, request: Request)] = []
    private static let capacity = Int(pr_capacity())
    private static let backlogLimit = 512
    /// Clients have usually given up by now; don't spend a slot on the lookup.
    private static let backlogExpiry: TimeInterval = 10
    var version: String { String(cString: pr_version()) }

    func start() throws {
        try startEngine(anchorsPath: nil, monitorNetwork: true)
    }

    /// Isolated diagnostic context: no path monitoring, NAT64 or family fallback.
    func startVerification(policy: EgressPolicy) throws {
        precondition(policy == .ipv4 || policy == .ipv6(nat64Prefix: nil))
        try startEngine(anchorsPath: nil, monitorNetwork: false, initialPolicy: policy)
    }

    private func startEngine(anchorsPath: String?, monitorNetwork: Bool, initialPolicy: EgressPolicy = .ipv4) throws {
        try queue.sync {
            guard !started else { return }
            guard let file = anchorsPath ?? Bundle.main.path(forResource: "root", ofType: "key") else {
                throw NSError(domain: "Resolver", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing root trust anchors"])
            }
            anchors = file
            context = try makeContext(initialPolicy)
            started = true; usable = true; policy = initialPolicy
            networkDetail = "Awaiting network path; IPv4 bootstrap"
            if let context { watch(context) }
            guard monitorNetwork else { return }
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { [weak self] path in self?.pathChanged(path) }
            self.monitor = monitor; monitor.start(queue: queue)
        }
    }

    #if DEBUG
    func testStart(anchorsPath: String, monitorNetwork: Bool = false) throws {
        try startEngine(anchorsPath: anchorsPath, monitorNetwork: monitorNetwork)
    }
    func testApply(_ selected: EgressPolicy) {
        queue.async { [self] in guard started else { return }; apply(selected) }
    }
    func testWatchdogTimeouts() {
        queue.async { [self] in
            for _ in 0..<3 {
                nextToken &+= 1
                requests[nextToken] = Request(name: "example.com.", type: 1, completion: { _ in })
                deliver(nextToken, Self.failure(-102))
            }
        }
    }
    func testTimeoutFirstPending() {
        queue.async { [self] in
            if let token = requests.keys.first { deliver(token, Self.failure(-102)) }
        }
    }
    #endif

    private func makeContext(_ selected: EgressPolicy) throws -> OpaquePointer {
        var error = [CChar](repeating: 0, count: 256)
        let create: (UnsafePointer<CChar>?) -> OpaquePointer? = { prefix in
            pr_create_network(self.anchors, selected.ipv4 ? 1 : 0, selected.ipv6 ? 1 : 0, prefix, &error, error.count)
        }
        let ctx: OpaquePointer?
        if let prefix = selected.nat64Prefix { ctx = prefix.withCString(create) }
        else { ctx = create(nil) }
        guard let ctx else {
            throw NSError(domain: "Resolver", code: 2, userInfo: [NSLocalizedDescriptionKey: String(cString: error)])
        }
        return ctx
    }

    /// Wakes when libunbound has results instead of polling. The descriptor
    /// is duplicated so it stays open until the cancel handler runs, although
    /// pr_destroy closes the original.
    private func watch(_ ctx: OpaquePointer) {
        unwatch()
        let fd = dup(pr_fd(ctx))
        guard fd >= 0 else { updateDeadlineTimer(); return }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in self?.poll() }
        source.setCancelHandler { close(fd) }
        readSource = source
        source.resume()
    }

    private func unwatch() {
        readSource?.cancel(); readSource = nil
    }

    private func poll() {
        if let ctx = context { pr_poll(ctx) }
        updateDeadlineTimer()
    }

    /// pr_poll also cancels lookups past their 15 s deadline. Tick once a
    /// second only while lookups are in flight; idle, nothing wakes up. If
    /// no read source could be created, poll every 50 ms instead.
    private func updateDeadlineTimer() {
        let interval: DispatchTimeInterval = readSource == nil ? .milliseconds(50) : .seconds(1)
        if requests.isEmpty || context == nil { deadlineTimer?.cancel(); deadlineTimer = nil; return }
        guard deadlineTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(readSource == nil ? 10 : 250))
        timer.setEventHandler { [weak self] in self?.poll() }
        deadlineTimer = timer
        timer.resume()
    }

    private func pathChanged(_ path: NWPath) {
        guard started else { return }
        pathRevision &+= 1
        let revision = pathRevision
        ipv6Probe?.cancel(); ipv6Probe = nil
        fallbackScheduled = false
        recoveryPending = false
        watchdog.resetEvidence()
        let selected = EgressPolicy.select(satisfied: path.status == .satisfied, ipv4: path.supportsIPv4, ipv6: path.supportsIPv6)
        // Debounce interface churn. Refresh context even if address families are
        // unchanged: sockets and cached server reachability belong to the old path.
        queue.asyncAfter(deadline: .now() + .milliseconds(300)) { [weak self] in
            guard let self, self.started, self.pathRevision == revision else { return }
            if selected == .dualStack {
                // Capability flags can include an IPv6 route that cannot reach
                // public authoritative DNS (observed on the build Mac). Keep working
                // IPv4 while testing IPv6 before enabling it.
                self.apply(.ipv4, trigger: .checkingIPv6)
                self.ipv6Health = "checking direct IPv6 DNS"
                let probe = IPv6Probe(queue: self.queue); self.ipv6Probe = probe
                probe.start { [weak self] healthy in
                    guard let self, self.started, self.pathRevision == revision else { return }
                    self.ipv6Probe = nil
                    self.ipv6Health = healthy ? "IPv6 DNS probe passed" : "IPv6 DNS probe failed; keeping IPv4"
                    if healthy { self.apply(.dualStack, trigger: .ipv6ProbePassed) }
                }
                return
            }
            self.ipv6Health = selected.ipv6 ? "IPv6-only path; no IPv4 fallback available" : "IPv6 unavailable on path"
            self.apply(selected)
            guard case .ipv6 = selected else { return }
            self.networkDetail = "IPv6; discovering NAT64 prefix using OS literal synthesis"
            self.discoveryQueue.async { [weak self] in
                var prefix = [CChar](repeating: 0, count: 80)
                let found = pr_nat64_discover(&prefix, prefix.count) == 1
                let value = found ? String(cString: prefix) : nil
                self?.queue.async { [weak self] in
                    guard let self, self.started, self.pathRevision == revision else { return }
                    if let value { self.apply(.ipv6(nat64Prefix: value), trigger: .nat64Discovered) }
                    else { self.networkDetail = "NAT64 not discovered; IPv4-only authoritative servers may fail. No upstream fallback." }
                }
            }
        }
    }

    private func apply(_ selected: EgressPolicy, trigger: StabilityEvent.Trigger = .pathUpdate) {
        let recovery = trigger == .watchdog
        watchdog.resetEvidence()
        if selected == .offline {
            awaitingUsableReply = nil
            onEvent?(.pathOffline, trigger)
            usable = false; policy = selected; networkDetail = "No usable network path"
            // No old-socket retries while offline. Outstanding callers receive a
            // bounded explicit error; future queries fail immediately.
            unwatch()
            replacing = true
            if let ctx = context { pr_destroy(ctx); context = nil }
            replacing = false
            failAll(-104)
            return
        }
        do {
            let new = try makeContext(selected)
            replacing = true
            if let old = context { pr_destroy(old) }
            context = new; replacing = false
            watch(new)
            policy = selected; usable = true; networkDetail = "Network configuration applied; reachability not guaranteed"
            awaitingUsableReply = trigger
            if recovery { onEvent?(.resolverRebuilt, trigger) }
            else {
                switch selected {
                case .ipv4: onEvent?(.ipv4, trigger)
                case .dualStack: onEvent?(.dualStack, trigger)
                case .ipv6(let prefix): onEvent?(prefix == nil ? .ipv6 : .nat64, trigger)
                case .offline: break
                }
            }
            // pr_destroy cancelled old work without delivering it. Resubmit once
            // on the new context, preserving the client's callback and token.
            for token in Array(requests.keys) { submit(token) }
            drainBacklog()
            updateDeadlineTimer()
        } catch {
            if recovery {
                // The previous context is still intact. Keep serving with it.
                onEvent?(.rebuildFailed, trigger)
                return
            }
            onEvent?(.pathConfigurationFailed, trigger)
            usable = false
            networkDetail = "Network configuration failed: \(error.localizedDescription)"
            unwatch()
            replacing = true
            if let old = context { pr_destroy(old); context = nil }
            replacing = false
            failAll(-105)
        }
    }

    private static func failure(_ code: Int32) -> ResolverAnswer {
        ResolverAnswer(wire: Data(), secure: false, bogus: false, error: code)
    }
    func resolve(_ name: String, type: UInt16, completion: @escaping (ResolverAnswer) -> Void) {
        queue.async { [self] in
            guard started, usable, context != nil else { completion(Self.failure(-104)); return }
            nextToken &+= 1
            let token = nextToken
            let request = Request(name: name, type: type, completion: completion)
            if requests.count < Self.capacity {
                requests[token] = request
                submit(token)
            } else if backlog.count < Self.backlogLimit {
                backlog.append((token, request))
            } else {
                completion(Self.failure(-100))
            }
            updateDeadlineTimer()
        }
    }

    /// Submits queued lookups while slots are free. Safe inside a libunbound
    /// callback: a slot is released before its callback runs.
    private func drainBacklog() {
        while requests.count < Self.capacity, usable, context != nil, !backlog.isEmpty {
            let (token, request) = backlog.removeFirst()
            if ProcessInfo.processInfo.systemUptime - request.accepted > Self.backlogExpiry {
                request.completion(Self.failure(-106))
                continue
            }
            requests[token] = request
            submit(token)
        }
    }

    /// Fails submitted and queued lookups exactly once.
    private func failAll(_ code: Int32) {
        let pending = Array(requests.values) + backlog.map(\.request)
        requests.removeAll(); backlog.removeAll()
        for request in pending { request.completion(Self.failure(code)) }
    }

    private func submit(_ token: UInt64) {
        guard let ctx = context, let request = requests[token] else { return }
        let error = pr_submit(ctx, request.name, Int32(request.type), token, Unmanaged.passUnretained(self).toOpaque()) { user, token, error, wire, length, secure, bogus in
            guard let user else { return }
            let owner = Unmanaged<Resolver>.fromOpaque(user).takeUnretainedValue()
            guard !owner.replacing else { return }
            let data = wire.map { Data(bytes: $0, count: length) } ?? Data()
            owner.deliver(token, ResolverAnswer(wire: data, secure: secure != 0, bogus: bogus != 0, error: error))
        }
        if error != 0 { requests.removeValue(forKey: token)?.completion(Self.failure(error)) }
    }

    private func deliver(_ token: UInt64, _ answer: ResolverAnswer) {
        if answer.error == -102 && policy == .dualStack {
            // A root probe is only a sample. If later recursive IPv6 work stalls,
            // retry on validated IPv4 transport, never a public DNS forwarder.
            // Do NOT delete ub_ctx from inside its ub_process callback.
            if !fallbackScheduled {
                fallbackScheduled = true
                let revision = pathRevision
                queue.async { [weak self] in
                    guard let self, self.started, self.pathRevision == revision else { return }
                    self.onEvent?(.ipv4Fallback, nil)
                    self.ipv6Health = "Dual-stack query timed out; retrying with IPv4 only"
                    self.apply(.ipv4, trigger: .ipv4Fallback)
                }
            }
            return
        }
        guard let request = requests.removeValue(forKey: token) else { return }
        if onEvent != nil {
            if answer.error == -102, !recoveryPending,
               watchdog.recordTimeout(at: ProcessInfo.processInfo.systemUptime) {
                scheduleRecovery()
            } else if answer.error == 0, !answer.bogus, answer.wire.count >= 12 {
                // NOERROR or NXDOMAIN is a usable reply. Neither SERVFAIL nor a
                // deliberately bogus DNSSEC response is evidence of health.
                let rcode = answer.wire[answer.wire.startIndex + 3] & 0x0f
                if rcode == 0 || rcode == 3 {
                    watchdog.resetEvidence()
                    if let trigger = awaitingUsableReply {
                        awaitingUsableReply = nil
                        onEvent?(.firstUsableReply, trigger)
                    }
                }
            }
        }
        request.completion(answer)
        drainBacklog()
    }

    private func scheduleRecovery() {
        recoveryPending = true
        let revision = pathRevision
        // Never delete a libunbound context inside its result callback.
        queue.async { [weak self] in
            guard let self, self.started, self.usable, self.pathRevision == revision else { return }
            self.recoveryPending = false
            self.apply(self.policy, trigger: .watchdog)
        }
    }

    func diagnostics(completion: @escaping ([String: Any]) -> Void) {
        queue.async { [self] in
            completion(["egress": policy.description, "networkDetail": networkDetail,
                        "networkUsable": usable && started, "ipv6Health": ipv6Health,
                        "pendingQueries": requests.count, "queuedQueries": backlog.count])
        }
    }

    func stop(completion: @escaping () -> Void = {}) {
        queue.async { [self] in
            started = false; usable = false; pathRevision &+= 1
            recoveryPending = false; watchdog = ResolverWatchdog(); awaitingUsableReply = nil
            monitor?.cancel(); monitor = nil
            ipv6Probe?.cancel(); ipv6Probe = nil
            unwatch()
            deadlineTimer?.cancel(); deadlineTimer = nil
            if let ctx = context { pr_destroy(ctx); context = nil }
            failAll(-103)
            completion()
        }
    }
}
