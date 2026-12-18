import XCTest
@testable import ProtocolCore

final class ProtocolCoreTests: XCTestCase {
    func query(_ name: String = "example.com", extra: [UInt8] = []) -> [UInt8] {
        var b: [UInt8] = [0x12,0x34,1,0,0,1,0,0,0,0,0,extra.isEmpty ? 0 : 1]
        for label in name.split(separator: ".") { b.append(UInt8(label.utf8.count)); b += label.utf8 }
        b += [0,0,1,0,1]; b += extra; return b
    }
    func testParseQuestion() throws {
        let q = try XCTUnwrap(DNSQuestion(Data(query())))
        XCTAssertEqual(q.name,"example.com."); XCTAssertEqual(q.type,1); XCTAssertEqual(q.maximumReply,512)
    }
    func testTruncationsNeverParse() {
        let b = query()
        for n in 0..<b.count { XCTAssertNil(DNSQuestion(Data(b.prefix(n))),"length \(n)") }
    }
    func testRejectCompressionAndMultipleQuestions() {
        var b = query(); b[12] = 0xC0; XCTAssertNil(DNSQuestion(Data(b)))
        b = query(); b[5] = 2; XCTAssertNil(DNSQuestion(Data(b)))
    }
    func testEDNS() throws {
        let q = try XCTUnwrap(DNSQuestion(Data(query(extra:[0,0,41,0x10,0,0,0,0x80,0,0,0]))))
        XCTAssertTrue(q.dnssecOK); XCTAssertEqual(q.maximumReply,1232)
        XCTAssertNil(DNSQuestion(Data(query(extra:[0,0,41,4,0,0,1,0,0,0,0]))))
    }
    func testRejectUnsupportedCDAndOptions() {
        var b=query(); b[3] = 0x10; XCTAssertNil(DNSQuestion(Data(b)))
        XCTAssertNil(DNSQuestion(Data(query(extra:[0,0,41,4,0,0,0,0,0,0,4,0,10,0,0]))))
    }
    func testBogusProducesServfailWithoutAD() throws {
        let q=try XCTUnwrap(DNSQuestion(Data(query())))
        let r=[UInt8](q.response(Data(),secure:false,bogus:true,failed:false))
        XCTAssertEqual(r[0],0x12); XCTAssertEqual(r[1],0x34); XCTAssertEqual(r[3]&15,2); XCTAssertEqual(r[3]&0x20,0)
    }
    func testSecureADRequiresClientSignal() throws {
        let q=try XCTUnwrap(DNSQuestion(Data(query())))
        let answer=q.error(0)
        XCTAssertEqual([UInt8](q.response(answer,secure:true,bogus:false,failed:false))[3]&0x20,0)
        var request=query(); request[3]=0x20
        let withAD=try XCTUnwrap(DNSQuestion(Data(request)))
        XCTAssertEqual([UInt8](withAD.response(answer,secure:true,bogus:false,failed:false))[3]&0x20,0x20)
    }
    func testLargeAnswersTruncate() throws {
        let q=try XCTUnwrap(DNSQuestion(Data(query())))
        var answer=[UInt8](q.error(0)); answer += [UInt8](repeating:0,count:600)
        let r=[UInt8](q.response(Data(answer),secure:false,bogus:false,failed:false))
        XCTAssertEqual(r[2]&2,2); XCTAssertEqual(r.count,q.questionEnd)
    }
    func testTCPAnswersDoNotUseUDPLimit() throws {
        let q = try XCTUnwrap(DNSQuestion(Data(query())))
        var answer = [UInt8](q.error(0)); answer += [UInt8](repeating: 0, count: 6000)
        let tcp = q.response(Data(answer), secure: false, bogus: false, failed: false, tcp: true)
        XCTAssertEqual(tcp.count, answer.count)
        XCTAssertEqual([UInt8](tcp)[2] & 2, 0)
        XCTAssertEqual([UInt8](q.response(Data(answer), secure: false, bogus: false, failed: false))[2] & 2, 2)
    }
    func testRootAndEscaping() throws {
        XCTAssertEqual(try XCTUnwrap(DNSQuestion(Data(query("")))).name,".")
        var b=query("a"); b[13]=46
        XCTAssertEqual(try XCTUnwrap(DNSQuestion(Data(b))).name,"\\046.")
    }
    func packet(ipv6: Bool) -> [UInt8] {
        let src: [UInt8] = ipv6 ? [0xfd,0x71,0x70,0x6f,0x63,0x6b,0,0,0,0,0,0,0,0,0,2] : [198,18,0,2]
        let dst=ipv6 ? UDPPacket.dns6 : UDPPacket.dns4
        let dns=query(), n=8+dns.count
        var udp: [UInt8]=[0xC0,0,0,53,0,0,0,0]
        Wire.put16(UInt16(n),&udp,4); udp+=dns
        let pseudo: [UInt8] = ipv6 ? src+dst+[0,0,UInt8(n>>8),UInt8(n&255),0,0,0,17] : src+dst+[0,17,UInt8(n>>8),UInt8(n&255)]
        Wire.put16(Wire.checksum(pseudo+udp),&udp,6)
        var ip=[UInt8](repeating:0,count:ipv6 ? 40 : 20)
        if ipv6 {
            ip[0]=0x60; Wire.put16(UInt16(n),&ip,4); ip[6]=17; ip[7]=64
            ip.replaceSubrange(8..<24,with:src); ip.replaceSubrange(24..<40,with:dst)
        } else {
            ip[0]=0x45; Wire.put16(UInt16(n+20),&ip,2); ip[8]=64; ip[9]=17
            ip.replaceSubrange(12..<16,with:src); ip.replaceSubrange(16..<20,with:dst)
            Wire.put16(Wire.checksum(ip),&ip,10)
        }
        return ip+udp
    }
    func testIPv4AndIPv6ParsingReplyChecksums() throws {
        for ipv6 in [false,true] {
            let b=packet(ipv6:ipv6), p=try XCTUnwrap(UDPPacket(Data(b)))
            XCTAssertEqual(p.ipv6,ipv6); XCTAssertEqual(p.sourcePort,49152)
            let q=try XCTUnwrap(DNSQuestion(p.dns)), r=[UInt8](p.reply(q.error(2)))
            let offset=ipv6 ? 40 : 20, udp=Array(r[offset...]), n=udp.count
            if !ipv6 { XCTAssertEqual(Wire.checksum(Array(r.prefix(20))),0) }
            let pseudo: [UInt8] = ipv6 ? p.destination+p.source+[0,0,UInt8(n>>8),UInt8(n&255),0,0,0,17] : p.destination+p.source+[0,17,UInt8(n>>8),UInt8(n&255)]
            XCTAssertEqual(Wire.checksum(pseudo+udp),0)
            XCTAssertEqual(Wire.u16(r,offset),53); XCTAssertEqual(Wire.u16(r,offset+2),49152)
        }
    }
    func testRejectFragmentsWrongDestinationTCPAndCorruption() {
        var b=packet(ipv6:true); b[6]=6; XCTAssertNil(UDPPacket(Data(b)))
        b=packet(ipv6:true); b[39]=9; XCTAssertNil(UDPPacket(Data(b)))
        b=packet(ipv6:true); b[b.count-1] ^= 1; XCTAssertNil(UDPPacket(Data(b)))
        b=packet(ipv6:false); b[6]=0x20; b[10]=0; b[11]=0; Wire.put16(Wire.checksum(Array(b.prefix(20))),&b,10)
        XCTAssertNil(UDPPacket(Data(b)))
    }
    func testMalformedPacketsDoNotCrash() {
        var state: UInt64=42
        for count in 0..<2000 {
            var b=[UInt8]()
            for _ in 0..<(count%300) { state=state &* 6364136223846793005 &+ 1; b.append(UInt8(truncatingIfNeeded:state>>32)) }
            _=UDPPacket(Data(b)); _=DNSQuestion(Data(b))
        }
    }
}
