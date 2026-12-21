import Foundation

final class Results: @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [ResolverAnswer] = []
    func add(_ answer: ResolverAnswer) { lock.lock(); answers.append(answer); lock.unlock() }
    func snapshot() -> [ResolverAnswer] { lock.lock(); defer { lock.unlock() }; return answers }
}
@main
struct LifecycleTest {
    static func wait(_ sem: DispatchSemaphore, _ seconds: Double = 25) {
        precondition(sem.wait(timeout: .now()+seconds) == .success, "Timed out")
    }
    static func status(_ r: Resolver) -> [String:Any] {
        let sem=DispatchSemaphore(value:0)
        // Access synchronized by the semaphore.
        nonisolated(unsafe) var value: [String:Any] = [:]
        r.diagnostics { value=$0;sem.signal() };wait(sem)
        return value
    }
    static func stop(_ r: Resolver) { let done=DispatchSemaphore(value:0);r.stop {done.signal()};wait(done) }
    static func main() throws {
        let anchors=CommandLine.arguments[1], r=Resolver()
        try r.testStart(anchorsPath:anchors)
        // Submit then immediately take path offline: cancellation must deliver
        // one explicit failure, never a stale success or duplicate callback.
        let cancelled=DispatchSemaphore(value:0), results=Results()
        r.resolve("example.com.",type:1) { results.add($0);cancelled.signal() }
        r.testApply(.offline);wait(cancelled)
        precondition(results.snapshot().count==1 && results.snapshot()[0].error == -104)
        let offline=DispatchSemaphore(value:0)
        r.resolve("example.com.",type:1) { precondition($0.error == -104);offline.signal() };wait(offline)
        precondition(status(r)["egress"] as? String == "offline")
        // Switch contexts with a request pending; original completion survives.
        r.testApply(.ipv6(nat64Prefix:nil))
        let moved=DispatchSemaphore(value:0), migrated=Results()
        r.resolve("example.com.",type:28) { migrated.add($0);moved.signal() }
        r.testApply(.ipv4);wait(moved)
        precondition(migrated.snapshot().count==1 && migrated.snapshot()[0].error==0 && !migrated.snapshot()[0].wire.isEmpty)
        // A single stall must finish once without discarding dual-stack state.
        r.testApply(.dualStack)
        let timedOut = DispatchSemaphore(value: 0), stalled = Results()
        r.resolve("example.com.", type: 1) { stalled.add($0); timedOut.signal() }
        r.testTimeoutFirstPending()
        wait(timedOut)
        precondition(stalled.snapshot().map { $0.error } == [-102])
        precondition(status(r)["egress"] as? String == EgressPolicy.dualStack.description)
        stop(r)
        precondition(stalled.snapshot().count == 1)
        precondition(results.snapshot().count==1 && migrated.snapshot().count==1)
        print("Resolver lifecycle: offline, recovery, in-flight AAAA migration, isolated timeout, exactly-once callbacks PASS")
        let fallback = DispatchSemaphore(value: 0)
        let dual = Resolver { kind, _ in
            if kind == .ipv4Fallback { fallback.signal() }
        }
        try dual.testStart(anchorsPath: anchors)
        dual.testApply(.dualStack)
        dual.testWatchdogTimeouts()
        wait(fallback, 5)
        precondition(status(dual)["egress"] as? String == "IPv4")
        stop(dual)
        print("Resolver dual stack: repeated stalls trigger IPv4 fallback PASS")
        let rebuilt = DispatchSemaphore(value: 0)
        let replyLogged = DispatchSemaphore(value: 0)
        let recovering = Resolver { kind, trigger in
            if kind == .resolverRebuilt && trigger == .watchdog { rebuilt.signal() }
            if kind == .firstUsableReply && trigger == .watchdog { replyLogged.signal() }
        }
        try recovering.testStart(anchorsPath: anchors)
        recovering.testWatchdogTimeouts()
        wait(rebuilt, 5)
        precondition(status(recovering)["egress"] as? String == "IPv4")
        let afterRebuild = DispatchSemaphore(value: 0), rebuiltResults = Results()
        recovering.resolve("example.com.", type: 1) { rebuiltResults.add($0); afterRebuild.signal() }
        wait(afterRebuild)
        wait(replyLogged, 1)
        precondition(rebuiltResults.snapshot().count == 1 && rebuiltResults.snapshot()[0].secure)
        stop(recovering)
        print("Resolver watchdog: repeated timeout rebuild and DNSSEC resolution afterward PASS")
        // A burst larger than the in-flight cap queues instead of failing.
        let burst=Resolver();try burst.testStart(anchorsPath:anchors)
        let burstCount=300, burstDone=DispatchSemaphore(value:0), burstResults=Results()
        for i in 0..<burstCount {
            burst.resolve("example.com.",type:i.isMultiple(of:2) ? 1 : 28) {
                burstResults.add($0); if burstResults.snapshot().count==burstCount { burstDone.signal() }
            }
        }
        wait(burstDone,60)
        let failed=burstResults.snapshot().filter { $0.error != 0 }
        precondition(failed.isEmpty, "Burst lookups failed: \(failed.map(\.error))")
        precondition(status(burst)["queuedQueries"] as? Int == 0 && status(burst)["pendingQueries"] as? Int == 0)
        // Cached answers arrive through the result-pipe wakeup, not the 1 s deadline tick.
        for _ in 0..<5 {
            let cached=DispatchSemaphore(value:0), began=Date()
            burst.resolve("example.com.",type:1) { precondition($0.error==0); cached.signal() }
            wait(cached)
            let elapsed=Date().timeIntervalSince(began)
            precondition(elapsed < 0.25, "Cached lookup took \(elapsed) s; result wakeup not firing")
        }
        stop(burst)
        print("Resolver burst: \(burstCount) concurrent lookups queued past the in-flight cap PASS")
        // Real NWPathMonitor + direct IPv6 probe: no signing or VPN activation.
        let live=Resolver();try live.testStart(anchorsPath:anchors,monitorNetwork:true)
        Thread.sleep(forTimeInterval:4)
        print("Live path diagnostics: \(status(live))")
        for (name,type,bogus) in [("example.com.",UInt16(28),false),("dnssec.works.",UInt16(1),false),("dnssec-failed.org.",UInt16(1),true)] {
            let done=DispatchSemaphore(value:0), result=Results()
            live.resolve(name,type:type) { result.add($0);done.signal() };wait(done)
            let a=result.snapshot()[0]
            precondition(a.error==0 && a.bogus==bogus && (bogus || a.secure), "Live query failed: \(name) error=\(a.error)")
            print("Live monitored resolver: \(name) type=\(type) secure=\(a.secure) bogus=\(a.bogus) PASS")
        }
        stop(live)
    }
}
