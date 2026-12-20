#!/usr/bin/env python3
"""Deterministic IP/TCP peer; exercises real lwIP without root or VPN activation.
Build .build/tcp/libpockettcp.so (or dylib) first; see BUILDING.md.
"""
import ctypes as C, struct as S, sys, time
lib=C.CDLL(sys.argv[1]); outputs=[]; queries=[]
OUT=C.CFUNCTYPE(None,C.c_void_p,C.c_void_p,C.c_size_t,C.c_int)
QUERY=C.CFUNCTYPE(None,C.c_void_p,C.c_uint64,C.c_void_p,C.c_size_t)
@OUT
def emit(_,ptr,n,fam): outputs.append(C.string_at(ptr,n))
@QUERY
def query(_,token,ptr,n): queries.append((token,C.string_at(ptr,n)))
lib.pt_start.argtypes=[C.c_void_p,OUT,QUERY];lib.pt_input.argtypes=[C.c_void_p,C.c_size_t];lib.pt_answer.argtypes=[C.c_uint64,C.c_void_p,C.c_size_t]
def checksum(b):
    if len(b)%2:b+=b'\0'
    n=sum(S.unpack('!%dH'%(len(b)//2),b))
    while n>>16:n=(n&65535)+(n>>16)
    return (~n)&65535
class Peer:
    def __init__(self,v6=False,port=42000):
        self.v6=v6;self.port=port;self.seq=12345;self.ack=0
        self.src=bytes.fromhex('fd71706f636b00000000000000000002') if v6 else bytes([198,18,0,2])
        self.dst=bytes.fromhex('fd71706f636b00000000000000000001') if v6 else bytes([198,18,0,1])
    def send(self,flags=16,data=b'',seq=None):
        t=S.pack('!HHIIBBHHH',self.port,53,self.seq if seq is None else seq,self.ack,5<<4,flags,8192,0,0)+data
        pseudo=self.src+self.dst+(S.pack('!I3xB',len(t),6) if self.v6 else S.pack('!BBH',0,6,len(t)))
        t=t[:16]+S.pack('!H',checksum(pseudo+t))+t[18:]
        if self.v6: ip=S.pack('!IHBB',6<<28,len(t),6,64)+self.src+self.dst
        else:
            ip=S.pack('!BBHHHBBH',0x45,0,20+len(t),0,0,64,6,0)+self.src+self.dst
            ip=ip[:10]+S.pack('!H',checksum(ip))+ip[12:]
        packet=ip+t;lib.pt_input(packet,len(packet));self.seq+=len(data)+(1 if flags&3 else 0)
    def drain(self):
        result=[]
        while outputs:
            p=outputs.pop(0)
            if (p[0]>>4==6)!=self.v6:continue
            o=40 if self.v6 else (p[0]&15)*4
            if p[o+9]&4: raise AssertionError('unexpected RST')
            h=(p[o+12]>>4)*4; seq=S.unpack_from('!I',p,o+4)[0];data=p[o+h:];flags=p[o+13]
            if data or flags&3:self.ack=(seq+len(data)+(1 if flags&3 else 0))&0xffffffff
            result.append((flags,data))
        return result
    def connect(self):
        self.send(2);r=self.drain();assert any(f&18==18 for f,d in r),r;self.send();self.drain()
assert lib.pt_start(None,emit,query)==0
assert lib.pt_busy()==0, 'idle stack must not need fast timers'
for v6 in [False,True]:
    p=Peer(v6);p.connect()
    payload=b'0123456789abcdef';frame=S.pack('!H',len(payload))+payload
    # Split length prefix; repeated TCP segment must not duplicate a DNS query.
    p.send(data=frame[:1]);p.drain();assert not queries
    old=p.seq;p.send(data=frame[1:]);p.drain();assert len(queries)==1
    p.send(data=frame[1:],seq=old);p.seq=old+len(frame)-1;p.drain();assert len(queries)==1
    token,data=queries.pop();assert data==payload
    answer=b'A'*6000;lib.pt_answer(token,answer,len(answer))
    received=b''
    for _ in range(30):
        r=p.drain();received+=b''.join(d for f,d in r)
        if len(received)==6002:break
        p.send();lib.pt_tick()
    assert received==S.pack('!H',6000)+answer,len(received)
    p.send();p.drain()
    # Two frames in one TCP write, asynchronous and in order.
    p.send(data=frame+frame);p.drain();assert len(queries)==1
    tok,_=queries.pop();lib.pt_answer(tok,b'one',3);assert len(queries)==1
    tok,_=queries.pop();lib.pt_answer(tok,b'two',3)
    received=b''
    for _ in range(10):
        received+=b''.join(d for f,d in p.drain());p.send();lib.pt_tick()
        if len(received)>=10:break
    assert received==b'\0\3one\0\3two',received
    p.send(17);p.drain()
    print(('IPv6' if v6 else 'IPv4')+': handshake, split framing, duplicate segment, 6KB answer, pipeline, FIN PASS')
# Withhold an ACK: stack must retransmit, not silently lose a DNS answer.
p=Peer(port=42003);p.connect();p.send(data=b'\0\x03abc');p.drain()
token,_=queries.pop();lib.pt_answer(token,b'retry',5)
first=p.drain();assert b''.join(d for f,d in first)==b'\0\x05retry'
retry=[]
for _ in range(32):
    time.sleep(.25);lib.pt_tick();retry+=p.drain()
    if any(d for f,d in retry):break
assert b''.join(d for f,d in retry)==b'\0\x05retry'
p.send();p.drain();p.send(17);p.drain()
print('lost ACK / retransmission PASS')
# Pending completion after stop must not access a freed client.
p=Peer(port=42001);p.connect();p.send(data=b'\0\x03abc');p.drain();token,_=queries.pop();lib.pt_stop();lib.pt_answer(token,b'late',4)
outputs.clear();assert lib.pt_start(None,emit,query)==0
p=Peer(port=42002);p.connect();assert lib.pt_busy()==1, 'open connection needs fast timers'
lib.pt_stop();assert lib.pt_busy()==0
print('stop, stale completion and restart PASS')
