#include "NAT64.h"
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

static void embed(uint8_t out[16], const uint8_t prefix[16], int bits, uint8_t last) {
    const uint8_t v4[4]={192,0,0,last};
    memset(out,0,16); memcpy(out,prefix,(size_t)bits/8);
    int o=bits/8;
    for(int i=0;i<4;i++) { if(o==8) o++; out[o++]=v4[i]; }
}
int pr_nat64_extract(const uint8_t a[16],const uint8_t b[16],char *out,size_t size) {
    const int lengths[]={32,40,48,56,64,96};
    if(!a || !b || !out || !size) return 0;
    out[0]=0;
    /* Never accept unspecified, multicast, link-local or IPv4-mapped addresses. */
    struct in6_addr addr; memcpy(&addr,a,16);
    if(IN6_IS_ADDR_UNSPECIFIED(&addr) || IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_V4MAPPED(&addr)) return 0;
    for(unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++) {
        uint8_t base[16]={0},aa[16],bb[16];int bits=lengths[i];
        memcpy(base,a,(size_t)bits/8);embed(aa,base,bits,170);embed(bb,base,bits,171);
        if(memcmp(a,aa,16) || memcmp(b,bb,16)) continue;
        char text[INET6_ADDRSTRLEN];if(!inet_ntop(AF_INET6,base,text,sizeof(text))) return 0;
        int n=snprintf(out,size,"%s/%d",text,bits);
        if(n<0 || (size_t)n>=size) {out[0]=0;return 0;}return 1;
    }
    return 0;
}
int pr_nat64_discover(char *out,size_t size) {
    if(!out || !size) return 0;out[0]=0;
#ifdef __APPLE__
    /* Apple's supported IPv4-literal synthesis API. AI_NUMERICHOST would
       suppress synthesis; never construct an address using an assumed /96. */
    struct addrinfo hints={0},*a=NULL,*b=NULL;
    hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_DGRAM;hints.ai_flags=AI_DEFAULT;
    if(getaddrinfo("192.0.0.170","53",&hints,&a)) return 0;
    if(getaddrinfo("192.0.0.171","53",&hints,&b)) {freeaddrinfo(a);return 0;}
    int found=0;
    for(struct addrinfo *x=a;x && !found;x=x->ai_next) {
        if(x->ai_family!=AF_INET6 || x->ai_addrlen<sizeof(struct sockaddr_in6)) continue;
        for(struct addrinfo *y=b;y && !found;y=y->ai_next) {
            if(y->ai_family!=AF_INET6 || y->ai_addrlen<sizeof(struct sockaddr_in6)) continue;
            found=pr_nat64_extract((const uint8_t *)&((struct sockaddr_in6 *)x->ai_addr)->sin6_addr,
                                  (const uint8_t *)&((struct sockaddr_in6 *)y->ai_addr)->sin6_addr,out,size);
        }
    }
    freeaddrinfo(a);freeaddrinfo(b);return found;
#else
    return 0; /* No guessed prefix on non-Darwin hosts. */
#endif
}
