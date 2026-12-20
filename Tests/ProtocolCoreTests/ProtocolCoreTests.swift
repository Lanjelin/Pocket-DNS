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
    func testOptionsAndCheckingDisabledAreAccepted() throws {
        let cookie: [UInt8] = [0,0,41,4,208,0,0,0,0,0,12, 0,10,0,8, 1,2,3,4,5,6,7,8]
        let padding: [UInt8] = [0,0,41,4,208,0,0,0,0,0,4, 0,12,0,0]
        let subnet: [UInt8] = [0,0,41,4,208,0,0,0,0,0,11, 0,8,0,7, 0,1,24,0, 192,0,2]
        for opt in [cookie, padding, subnet] {
            let q = try XCTUnwrap(DNSQuestion(Data(query(extra: opt))))
            XCTAssertTrue(q.hasEDNS)
            // Options are not echoed; the reply carries a plain OPT.
            XCTAssertEqual(Array(q.error(2).suffix(11)), [0,0,41,4,208,0,0,0,0,0,0])
        }
        var cd = query(); cd[3] = 0x10
        let q = try XCTUnwrap(DNSQuestion(Data(cd)))
        XCTAssertEqual([UInt8](q.error(2))[3], 0x92)
        var answer = [UInt8](q.error(0)); answer[3] = 0x80
        XCTAssertEqual([UInt8](q.response(Data(answer), secure: false, bogus: false, failed: false))[3] & 0x10, 0x10)
        XCTAssertEqual([UInt8](q.blocked())[3] & 0x10, 0x10)
    }

    private func refusal(_ b: [UInt8]) -> (Data, String)? {
        if case .reply(let data, let reason) = DNSQuestion.classify(Data(b)) { return (data, reason) }
        return nil
    }

    func testUnsupportedQueriesGetExplicitReplies() throws {
        // Unknown EDNS version: BADVERS = extended code 1, header code 0, OPT version 0.
        let (badvers, _) = try XCTUnwrap(refusal(query(extra: [0,0,41,4,0,0,1,0,0,0,0])))
        let v = [UInt8](badvers)
        XCTAssertEqual(v[3] & 15, 0); XCTAssertEqual(Array(v.suffix(11)), [0,0,41,4,0,1,0,0,0,0,0])
        // ANY and other meta types: NOTIMP, question echoed.
        var any = query(); Wire.put16(255, &any, any.count - 4)
        let (notimp, _) = try XCTUnwrap(refusal(any))
        XCTAssertEqual([UInt8](notimp), [0x12,0x34,0x81,0x84,0,1,0,0,0,0,0,0] + Array(any[12...]))
        // Non-IN class: REFUSED.
        var chaos = query(); Wire.put16(3, &chaos, chaos.count - 2)
        XCTAssertEqual([UInt8](try XCTUnwrap(refusal(chaos)).0)[3] & 15, 5)
        // Other opcodes: header-only NOTIMP, opcode copied.
        var status = query(); status[2] = 0x11
        XCTAssertEqual([UInt8](try XCTUnwrap(refusal(status)).0), [0x12,0x34,0x91,0x84,0,0,0,0,0,0,0,0])
        // Malformed: header-only FORMERR.
        for bad in [query() + [0], query(extra: [0,0,41,4,0,0,0,0,0,0,4, 0,10,0,9]), { var b = query(); b[5] = 2; return b }()] {
            XCTAssertEqual([UInt8](try XCTUnwrap(refusal(bad)).0), [0x12,0x34,0x81,0x81,0,0,0,0,0,0,0,0])
        }
    }

    func testResponsesAndShortMessagesAreIgnored() {
        var response = query(); response[2] |= 0x80
        for b in [response, Array(query().prefix(11))] {
            guard case .ignore = DNSQuestion.classify(Data(b)) else { return XCTFail("expected ignore") }
        }
    }

    func testBlockedReplyIncludesOPTForEDNSClients() throws {
        let q = try XCTUnwrap(DNSQuestion(Data(query(extra: [0,0,41,4,208,0,0,0x80,0,0,0]))))
        let r = [UInt8](q.blocked())
        XCTAssertEqual(Wire.u16(r, 6), 1); XCTAssertEqual(Wire.u16(r, 10), 1)
        XCTAssertEqual(Array(r.suffix(15)), [0,0,0,0] + [0,0,41,4,208,0,0,0x80,0,0,0])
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
    private func replyRecord(_ owner: [UInt8], _ type: UInt16, _ data: [UInt8]) -> [UInt8] {
        var header = [UInt8](repeating: 0, count: 10)
        Wire.put16(type, &header, 0)
        Wire.put16(1, &header, 2)
        Wire.put16(300, &header, 6)
        Wire.put16(UInt16(data.count), &header, 8)
        return owner + header + data
    }

    func testPlainClientGetsNoUnsolicitedRRSIGOrOPT() throws {
        for (kind, record) in [(UInt16(1), [192, 0, 2, 9] as [UInt8]), (UInt16(28), [UInt8](repeating: 1, count: 16))] {
            var request = query()
            Wire.put16(kind, &request, request.count - 4)
            let q = try XCTUnwrap(DNSQuestion(Data(request)))
            var answer = [UInt8](q.error(0))
            answer[7] = 2; answer[11] = 1
            answer += replyRecord([0xc0,12], kind, record)
            answer += replyRecord([0xc0,12], 46, [UInt8](repeating: 0, count: 470))
            answer += [0,0,41,4,208,0,0,128,0,0,0]
            for tcp in [false, true] {
                var expected = [UInt8](q.error(0))
                expected[7] = 1
                expected += replyRecord([0xc0,12], kind, record)
                XCTAssertEqual(q.response(Data(answer), secure: true, bogus: false, failed: false, tcp: tcp), Data(expected))
            }
        }
    }

    func testEDNSUsesClientNegotiationAndPreservesRequestedSignatures() throws {
        let source = try XCTUnwrap(DNSQuestion(Data(query())))
        let sig = replyRecord([0xc0,12], 46, [0,1,13,2])
        var answer = [UInt8](source.error(0))
        answer[7] = 2; answer[11] = 1
        answer += replyRecord([0xc0,12], 1, [192,0,2,9]) + sig
        answer += [0,0,41,16,0,0,0,128,0,0,4,0,12,0,0]
        for doBit: UInt8 in [0, 128] {
            let opt: [UInt8] = [0,0,41,4,0,0,0,doBit,0,0,0]
            let q = try XCTUnwrap(DNSQuestion(Data(query(extra: opt))))
            let r = [UInt8](q.response(Data(answer), secure: true, bogus: false, failed: false))
            XCTAssertEqual(r[7], doBit != 0 ? 2 : 1)
            XCTAssertEqual(r[11], 1)
            XCTAssertEqual(Array(r.suffix(11)), opt)
            XCTAssertEqual(r[3] & 0x20, doBit != 0 ? 0x20 : 0)
            XCTAssertEqual(Array(q.error(2).suffix(11)), opt)
        }
        var direct = query()
        Wire.put16(46, &direct, direct.count - 4)
        let q = try XCTUnwrap(DNSQuestion(Data(direct)))
        var directAnswer = [UInt8](q.error(0))
        directAnswer[7] = 1
        directAnswer += sig
        XCTAssertEqual(q.response(Data(directAnswer), secure: true, bogus: false, failed: false), Data(directAnswer))
    }

    func testCompressedAliasSurvivesRemovedRecord() throws {
        let q = try XCTUnwrap(DNSQuestion(Data(query())))
        var answer = [UInt8](q.error(0))
        answer[7] = 3
        answer += replyRecord([0xc0,12], 46, [0,1,13,2])
        let aliasOffset = UInt8(answer.count + 12)
        answer += replyRecord([0xc0,12], 5, [3,119,119,119,0xc0,12])
        answer += replyRecord([0xc0,aliasOffset], 1, [192,0,2,9])
        let r = q.response(Data(answer), secure: true, bogus: false, failed: false)
        XCTAssertEqual([UInt8](r)[7], 2)
        XCTAssertEqual(DNSReplySummary(r, question: q).records, ["CNAME www.example.com.", "A 192.0.2.9"])
        XCTAssertEqual(Array(r.suffix(16).prefix(2)), [0xc0, UInt8(q.questionEnd + 12)])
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
