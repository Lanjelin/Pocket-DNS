import Foundation
import Network

/// A bounded, direct DNS probe, not a forwarder. Its answer is never served to
/// clients or treated as DNSSEC-validated data. Only transport health is inferred.
final class IPv6Probe {
    private let queue: DispatchQueue
    private var connection: NWConnection?
    private var timeout: DispatchWorkItem?
    private var completion: ((Bool) -> Void)?
    private var remaining: [String] = []
    init(queue: DispatchQueue) { self.queue = queue }

    func start(completion: @escaping (Bool) -> Void) {
        cancel()
        self.completion = completion
        // A-root and K-root. Numeric IPv6 endpoints cannot recurse through our DNS.
        remaining = ["2001:503:ba3e::2:30", "2001:7fd::1"]
        attempt()
    }
    private func attempt() {
        guard !remaining.isEmpty else { finish(false); return }
        let host = remaining.removeFirst()
        let id = UInt16.random(in: 0...65535)
        // Root NS, no recursion desired; fixed-size query, no private hostname.
        let query = Data([UInt8(id >> 8),UInt8(id & 255),0,0,0,1,0,0,0,0,0,0,0,0,2,0,1])
        let c = NWConnection(host: NWEndpoint.Host(host), port: 53, using: .udp)
        connection = c
        let deadline = DispatchWorkItem { [weak self, weak c] in
            guard let self, let c, self.connection === c else { return }
            self.nextAttempt()
        }
        timeout = deadline
        queue.asyncAfter(deadline: .now() + .milliseconds(1500), execute: deadline)
        c.stateUpdateHandler = { [weak self, weak c] state in
            guard let self, let c, self.connection === c else { return }
            switch state {
            case .ready:
                c.send(content: query, completion: .contentProcessed { [weak self, weak c] error in
                    guard let self, let c, self.connection === c else { return }
                    if error != nil { self.nextAttempt() }
                })
                c.receiveMessage { [weak self, weak c] data, _, _, error in
                    guard let self, let c, self.connection === c else { return }
                    if error == nil, let data, data.count >= 17 {
                        let b = [UInt8](data)
                        if Wire.u16(b,0) == id, b[2] & 0x80 != 0, b[3] & 15 == 0,
                           Wire.u16(b,4) == 1, Wire.u16(b,6) > 0,
                           b[12...16].elementsEqual(query[12...16]) {
                            self.finish(true); return
                        }
                    }
                    self.nextAttempt()
                }
            case .failed, .cancelled: self.nextAttempt()
            default: break
            }
        }
        c.start(queue: queue)
    }
    private func disconnect() {
        timeout?.cancel(); timeout = nil
        let old = connection; connection = nil
        old?.stateUpdateHandler = nil; old?.cancel()
    }
    private func nextAttempt() { disconnect(); attempt() }
    private func finish(_ healthy: Bool) {
        disconnect(); remaining.removeAll()
        let done = completion; completion = nil; done?(healthy)
    }
    func cancel() { disconnect(); remaining.removeAll(); completion = nil }
}
