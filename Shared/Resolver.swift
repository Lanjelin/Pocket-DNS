import Foundation

struct ResolverAnswer {
    let wire: Data
    let secure: Bool
    let bogus: Bool
    let error: Int32
}

final class Resolver: @unchecked Sendable {
    private let queue = DispatchQueue(label: "local.pocketresolver.unbound")
    private var context: OpaquePointer?
    private var timer: DispatchSourceTimer?
    private var nextToken: UInt64 = 0
    private var callbacks: [UInt64: (ResolverAnswer) -> Void] = [:]
    var version: String { String(cString: pr_version()) }

    func start() throws {
        try queue.sync {
            guard context == nil else { return }
            guard let anchors = Bundle.main.path(forResource: "root", ofType: "key") else {
                throw NSError(domain: "Resolver", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing root trust anchors"])
            }
            var error = [CChar](repeating: 0, count: 256)
            context = pr_create(anchors, &error, error.count)
            guard context != nil else {
                throw NSError(domain: "Resolver", code: 2, userInfo: [NSLocalizedDescriptionKey: String(cString: error)])
            }
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now(), repeating: .milliseconds(50))
            timer.setEventHandler { [weak self] in
                if let ctx = self?.context { pr_poll(ctx) }
            }
            self.timer = timer
            timer.resume()
        }
    }

    func resolve(_ name: String, type: UInt16, completion: @escaping (ResolverAnswer) -> Void) {
        queue.async { [self] in
            guard let ctx = context else {
                completion(ResolverAnswer(wire: Data(), secure: false, bogus: false, error: -1)); return
            }
            nextToken &+= 1
            let token = nextToken
            callbacks[token] = completion
            let error = pr_submit(ctx, name, Int32(type), token, Unmanaged.passUnretained(self).toOpaque()) { user, token, error, wire, length, secure, bogus in
                guard let user else { return }
                let owner = Unmanaged<Resolver>.fromOpaque(user).takeUnretainedValue()
                let data = wire.map { Data(bytes: $0, count: length) } ?? Data()
                owner.callbacks.removeValue(forKey: token)?(ResolverAnswer(wire: data, secure: secure != 0, bogus: bogus != 0, error: error))
            }
            if error != 0 { callbacks.removeValue(forKey: token)?(ResolverAnswer(wire: Data(), secure: false, bogus: false, error: error)) }
        }
    }

    func stop(completion: @escaping () -> Void = {}) {
        queue.async { [self] in
            timer?.cancel(); timer = nil
            if let ctx = context { pr_destroy(ctx); context = nil }
            completion()
        }
    }
}
