import Foundation

struct UDPPacket {
    let source: [UInt8]
    let destination: [UInt8]
    let sourcePort: UInt16
    let dns: Data
    let ipv6: Bool
    static let dns4: [UInt8] = [198,18,0,1]
    static let dns6: [UInt8] = [0xfd,0x71,0x70,0x6f,0x63,0x6b,0,0,0,0,0,0,0,0,0,1]

    init?(_ packet: Data) {
        let b = [UInt8](packet)
        guard b.count >= 28 else { return nil }
        let version = b[0] >> 4
        let offset: Int
        if version == 4 {
            offset = Int(b[0] & 15) * 4
            guard offset >= 20, b.count >= offset+8, Int(Wire.u16(b,2)) == b.count,
                  b[9] == 17, Wire.u16(b,6) & 0x3FFF == 0,
                  Wire.checksum(Array(b.prefix(offset))) == 0 else { return nil }
            source = Array(b[12..<16]); destination = Array(b[16..<20]); ipv6 = false
            guard destination == Self.dns4 else { return nil }
        } else if version == 6 {
            offset = 40
            guard b.count >= 48, b[6] == 17, Int(Wire.u16(b,4))+40 == b.count else { return nil }
            source = Array(b[8..<24]); destination = Array(b[24..<40]); ipv6 = true
            guard destination == Self.dns6 else { return nil }
        } else { return nil }
        guard Wire.u16(b,offset+2) == 53, Int(Wire.u16(b,offset+4)) == b.count-offset else { return nil }
        sourcePort = Wire.u16(b,offset)
        let udp = Array(b[offset...])
        if ipv6 || Wire.u16(b,offset+6) != 0 {
            let pseudo: [UInt8] = ipv6
                ? source+destination+[0,0,UInt8(udp.count >> 8),UInt8(udp.count & 255),0,0,0,17]
                : source+destination+[0,17,UInt8(udp.count >> 8),UInt8(udp.count & 255)]
            guard Wire.checksum(pseudo+udp) == 0 else { return nil }
        }
        dns = Data(b[(offset+8)...])
    }

    func reply(_ payload: Data) -> Data {
        let body = [UInt8](payload), size = body.count+8
        var udp = [UInt8](repeating: 0, count: 8)
        Wire.put16(53,&udp,0); Wire.put16(sourcePort,&udp,2); Wire.put16(UInt16(size),&udp,4)
        udp += body
        let pseudo: [UInt8] = ipv6
            ? destination+source+[0,0,UInt8(size >> 8),UInt8(size & 255),0,0,0,17]
            : destination+source+[0,17,UInt8(size >> 8),UInt8(size & 255)]
        let checksum = Wire.checksum(pseudo+udp)
        Wire.put16(checksum == 0 ? 65535 : checksum,&udp,6)
        var ip = [UInt8](repeating: 0, count: ipv6 ? 40 : 20)
        if ipv6 {
            ip[0] = 0x60; Wire.put16(UInt16(size),&ip,4); ip[6] = 17; ip[7] = 64
            ip.replaceSubrange(8..<24,with: destination); ip.replaceSubrange(24..<40,with: source)
        } else {
            ip[0] = 0x45; Wire.put16(UInt16(20+size),&ip,2); ip[8] = 64; ip[9] = 17
            ip.replaceSubrange(12..<16,with: destination); ip.replaceSubrange(16..<20,with: source)
            Wire.put16(Wire.checksum(ip),&ip,10)
        }
        return Data(ip+udp)
    }
}
