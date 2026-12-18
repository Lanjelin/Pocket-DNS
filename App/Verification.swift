import Foundation
import Network

/// Tests actual TCP sockets to the phone's synthetic tunnel destinations.
/// Does not enable the VPN, modify the production resolver, or use a forwarder.
final class TunnelTCPCheck: @unchecked Sendable {
    private let queue = DispatchQueue(label: "local.pocketresolver.verification.tcp")
    private var connection: NWConnection?
    private var deadline: DispatchWorkItem?
    private var done: ((String) -> Void)?
    private var received = Data()
    private let query = VerificationDNS.query(id: UInt16.random(in: 0...65535))

    func run(host: String, completion: @escaping (String) -> Void) {
        queue.async { [self] in
            done = completion
            let c = NWConnection(host: NWEndpoint.Host(host), port: 53, using: .tcp)
            connection = c
            let timeout = DispatchWorkItem { [weak self] in self?.finish("FAIL: TCP timed out (20 seconds)") }
            deadline = timeout; queue.asyncAfter(deadline: .now()+20, execute: timeout)
            c.stateUpdateHandler = { [weak self] state in
                guard let self, self.done != nil else { return }
                switch state {
                case .ready:
                    let frame = Data([UInt8(self.query.count >> 8), UInt8(self.query.count & 255)]) + self.query
                    c.send(content: frame, completion: .contentProcessed { [weak self] error in
                        if let error { self?.finish("FAIL: \(error.localizedDescription)") }
                    })
                    self.receive()
                case .failed(let error): self.finish("FAIL: \(error.localizedDescription)")
                default: break
                }
            }
            c.start(queue: queue)
        }
    }
    private func receive() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65537-received.count) { [weak self] data, _, ended, error in
            guard let self, self.done != nil else { return }
            if let data { self.received.append(data) }
            if self.received.count >= 2 {
                let b = [UInt8](self.received.prefix(2)), size = Int(Wire.u16(b,0))
                guard size >= 12 else { self.finish("FAIL: invalid TCP DNS length"); return }
                if self.received.count >= size+2 {
                    let wire = Data(self.received.dropFirst(2).prefix(size))
                    self.finish(VerificationDNS.validAnswer(wire, query: self.query)
                                ? "PASS: TCP answer validated (\(size) bytes)" : "FAIL: mismatched, truncated or unsuccessful TCP DNS answer")
                    return
                }
            }
            if let error { self.finish("FAIL: \(error.localizedDescription)") }
            else if ended { self.finish("FAIL: connection closed before complete answer") }
            else { self.receive() }
        }
    }
    private func finish(_ result: String) {
        guard let callback = done else { return }
        done = nil; deadline?.cancel(); deadline = nil
        connection?.stateUpdateHandler = nil; connection?.cancel(); connection = nil
        callback(result)
    }
}

@MainActor
extension TunnelModel {
    func runVerification() {
        guard !verificationRunning, !resolverProbeRunning else { return }
        verificationRunning = true
        verification = "Running fixed public-name checks; keep this screen open."
        Task {
            var lines: [String] = []
            @MainActor func report(_ line: String) { lines.append(line); verification = lines.joined(separator: "\n") }
            // Avoid mistaking a route outside the extension for a tunnel check.
            if tunnelConnected {
                for host in ["198.18.0.1", "fd71:706f:636b::1"] {
                    let check = TunnelTCPCheck()
                    let result = await withCheckedContinuation { continuation in
                        check.run(host: host) { [check] result in
                            _ = check // Retain until timeout or completion, including optimized builds.
                            continuation.resume(returning: result)
                        }
                    }
                    report("Tunnel TCP \(host): \(result)")
                }
                refreshDiagnostics()
            } else { report("SKIP: tunnel TCP requires an already active VPN. Enable it yourself, then rerun.") }
            for policy in [EgressPolicy.ipv4, .ipv6(nat64Prefix: nil)] {
                let engine = Resolver()
                do { try engine.startVerification(policy: policy) }
                catch { report("\(policy.description): FAIL: \(error.localizedDescription)"); continue }
                report("Testing isolated \(policy.description)…")
                for (name, type, expectation) in [("example.com.", UInt16(1), 0), ("dnssec.works.", UInt16(1), 1), ("dnssec-failed.org.", UInt16(1), 2)] {
                    let answer = await withCheckedContinuation { continuation in
                        engine.resolve(name, type: type) { continuation.resume(returning: $0) }
                    }
                    let b = [UInt8](answer.wire)
                    let hasAnswer = b.count >= 12 && b[3] & 15 == 0 && Wire.u16(b,6) > 0
                    let passed = answer.error == 0 && (expectation == 2 ? answer.bogus : (!answer.bogus && hasAnswer && (expectation != 1 || answer.secure)))
                    report("\(policy.ipv4 ? "IPv4-only" : "IPv6-only") \(name): \(passed ? "PASS" : "FAIL") (error=\(answer.error), secure=\(answer.secure), bogus=\(answer.bogus))")
                }
                await withCheckedContinuation { continuation in engine.stop { continuation.resume() } }
            }
            report("Finished. Family checks use fresh isolated Unbound contexts, not the tunnel or NAT64. Failures can reflect network restrictions. NAT64 remains unverified; network changes during tests invalidate the run.")
            verificationRunning = false
        }
    }
}
