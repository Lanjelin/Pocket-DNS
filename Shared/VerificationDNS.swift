import Foundation

/// Fixed public test query; no user browsing names are collected.
enum VerificationDNS {
    static func query(id: UInt16) -> Data {
        var b: [UInt8] = [0,0,1,0,0,1,0,0,0,0,0,0]
        Wire.put16(id, &b, 0)
        for label in ["example", "com"] { b.append(UInt8(label.count)); b += label.utf8 }
        b += [0,0,1,0,1]
        return Data(b)
    }
    static func validAnswer(_ data: Data, query: Data) -> Bool {
        let b = [UInt8](data), q = [UInt8](query)
        guard b.count >= q.count, q.count >= 17, Wire.u16(b,0) == Wire.u16(q,0),
              b[2] & 0xFA == 0x80, b[3] & 15 == 0, Wire.u16(b,4) == 1,
              Wire.u16(b,6) > 0, b[12..<q.count].elementsEqual(q[12...]) else { return false }
        var i = q.count
        var found = false
        func skipName() -> Bool {
            var length = 0
            while i < b.count {
                let n = Int(b[i]); i += 1
                if n == 0 { return true }
                if n & 0xC0 == 0xC0 {
                    guard i < b.count else { return false }
                    let offset = ((n & 63) << 8) | Int(b[i]); i += 1
                    return offset >= 12 && offset < i-2
                }
                guard n <= 63, i+n <= b.count else { return false }
                length += n+1; guard length <= 254 else { return false }; i += n
            }
            return false
        }
        let answers = Int(Wire.u16(b,6))
        let total = answers + Int(Wire.u16(b,8)) + Int(Wire.u16(b,10))
        for record in 0..<total {
            guard skipName(), i+10 <= b.count else { return false }
            let type = Wire.u16(b,i), cls = Wire.u16(b,i+2), size = Int(Wire.u16(b,i+8)); i += 10
            guard i+size <= b.count else { return false }
            if record < answers && type == 1 && cls == 1 && size == 4 { found = true }
            i += size
        }
        return found && i == b.count
    }
}
