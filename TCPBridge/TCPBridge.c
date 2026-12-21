#include "TCPBridge.h"
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/netif.h"
#include "lwip/ip.h"
#include "lwip/timeouts.h"
#include "lwip/priv/tcp_priv.h"
#include <time.h>
#include <string.h>
#define CLIENTS 16
#define INPUT_MAX 4098
struct client { struct tcp_pcb *pcb; uint64_t token; unsigned used, idle; int pending, eof; uint8_t input[INPUT_MAX]; uint8_t *output; size_t length, offset; };
static struct client clients[CLIENTS];
static struct netif interface;
static struct tcp_pcb *listener;
static void *context;
static pt_output emit;
static pt_query query;
static uint64_t serial;
static int initialized, active;
u32_t sys_now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u32_t)((uint64_t)t.tv_sec*1000+t.tv_nsec/1000000); }
static void clear(struct client *c) { free(c->output); memset(c,0,sizeof(*c)); }
static err_t abort_client(struct client *c) { struct tcp_pcb *p=c->pcb; clear(c); tcp_abort(p); return ERR_ABRT; }
static void error_cb(void *arg, err_t err) { (void)err; clear(arg); }
static void process(struct client *c) {
    if(c->pending || c->output || c->used<2) return;
    unsigned n=((unsigned)c->input[0]<<8)|c->input[1];
    if(!n || n>4096) { abort_client(c); return; }
    if(c->used<n+2) return;
    uint8_t copy[4096]; memcpy(copy,c->input+2,n);
    memmove(c->input,c->input+n+2,c->used-n-2); c->used-=n+2;
    c->pending=1; c->token=++serial;
    query(context,c->token,copy,n);
}
static err_t flush(struct client *c) {
    while(c->output && c->offset<c->length) {
        size_t n=c->length-c->offset; if(n>tcp_sndbuf(c->pcb)) n=tcp_sndbuf(c->pcb);
        if(!n) break;
        err_t e=tcp_write(c->pcb,c->output+c->offset,(u16_t)n,TCP_WRITE_FLAG_COPY);
        if(e==ERR_MEM) break;
        if(e!=ERR_OK) return abort_client(c);
        c->offset+=n;
    }
    tcp_output(c->pcb);
    if(c->output && c->offset==c->length) { free(c->output); c->output=NULL; c->length=c->offset=0; }
    process(c);
    if(!c->pcb) return ERR_ABRT;
    if(c->eof && !c->pending && !c->output) {
        /* An incomplete final frame cannot be resolved. */
        if(c->used) return abort_client(c);
        struct tcp_pcb *p=c->pcb;
        tcp_arg(p,NULL); tcp_recv(p,NULL); tcp_sent(p,NULL); tcp_err(p,NULL); tcp_poll(p,NULL,0);
        if(tcp_close(p)!=ERR_OK) tcp_abort(p);
        clear(c);
    }
    return ERR_OK;
}
static err_t sent_cb(void *arg, struct tcp_pcb *p, u16_t n) { (void)p;(void)n; struct client *c=arg; c->idle=0; return flush(c); }
static err_t poll_cb(void *arg, struct tcp_pcb *p) { (void)p; struct client *c=arg; if(++c->idle>=30) return abort_client(c); return flush(c); }
static err_t receive(void *arg, struct tcp_pcb *p, struct pbuf *b, err_t err) {
    struct client *c=arg;
    if(!b) { c->eof=1; return flush(c); }
    if(err!=ERR_OK) { pbuf_free(b); return abort_client(c); }
    if(c->used+b->tot_len>INPUT_MAX) { pbuf_free(b); return abort_client(c); }
    unsigned n=b->tot_len; pbuf_copy_partial(b,c->input+c->used,n,0); c->used+=n;
    pbuf_free(b); tcp_recved(p,(u16_t)n); c->idle=0; process(c);
    return c->pcb ? ERR_OK : ERR_ABRT;
}
static err_t accept_cb(void *arg, struct tcp_pcb *p, err_t err) {
    (void)arg; if(err!=ERR_OK) return err;
    for(int i=0;i<CLIENTS;i++) if(!clients[i].pcb) {
        struct client *c=&clients[i]; clear(c); c->pcb=p;
        tcp_arg(p,c); tcp_recv(p,receive); tcp_err(p,error_cb); tcp_sent(p,sent_cb); tcp_poll(p,poll_cb,2);
        return ERR_OK;
    }
    tcp_abort(p); return ERR_ABRT;
}
static err_t output4(struct netif *n, struct pbuf *p, const ip4_addr_t *a) {
    (void)n;(void)a; uint8_t b[1280]; if(p->tot_len>sizeof(b)) return ERR_BUF;
    pbuf_copy_partial(p,b,p->tot_len,0); emit(context,b,p->tot_len,4); return ERR_OK;
}
static err_t output6(struct netif *n, struct pbuf *p, const ip6_addr_t *a) { (void)a; return output4(n,p,NULL); }
/* output4 determines the family from the packet in Swift, not its last argument. */
static err_t init_interface(struct netif *n) { n->name[0]='p';n->name[1]='u';n->mtu=1280;n->output=output4;n->output_ip6=output6;return ERR_OK; }
int pt_start(void *ctx, pt_output out, pt_query resolve) {
    if(active) return -1;
    if(!initialized) {
        lwip_init(); ip4_addr_t a,mask,gw; IP4_ADDR(&a,198,18,0,1);IP4_ADDR(&mask,255,255,255,252);ip4_addr_set_zero(&gw);
        if(!netif_add(&interface,&a,&mask,&gw,NULL,init_interface,ip_input)) return -1;
        ip6_addr_t a6; ip6addr_aton("fd71:706f:636b::1",&a6); netif_ip6_addr_set(&interface,0,&a6); netif_ip6_addr_set_state(&interface,0,IP6_ADDR_PREFERRED);
        netif_set_default(&interface);netif_set_up(&interface);netif_set_link_up(&interface);initialized=1;
    }
    context=ctx;emit=out;query=resolve;
    struct tcp_pcb *p=tcp_new_ip_type(IPADDR_TYPE_ANY); if(!p) return -1;
    ip_set_option(p, SOF_REUSEADDR);
    if(tcp_bind(p,IP_ANY_TYPE,53)!=ERR_OK) {tcp_abort(p);return -1;}
    listener=tcp_listen_with_backlog(p,8); if(!listener) {tcp_abort(p);return -1;}
    tcp_accept(listener,accept_cb);active=1;return 0;
}
void pt_input(const uint8_t *b, size_t n) {
    if(!active || n<40 || n>65535) return;
    /* Restrict input to TCP at our synthetic DNS addresses. No forwarding. */
    unsigned o=0;
    if((b[0]>>4)==4) { static const uint8_t a[]={198,18,0,1}; o=(b[0]&15)*4; if(o<20 || n<o+20 || b[9]!=6 || memcmp(b+16,a,4)) return; }
    else if((b[0]>>4)==6) { static const uint8_t a[]={0xfd,0x71,0x70,0x6f,0x63,0x6b,0,0,0,0,0,0,0,0,0,1};o=40;if(n<60 || b[6]!=6 || memcmp(b+24,a,16)) return; }
    else return;
    if(b[o+2]!=0 || b[o+3]!=53) return;
    struct pbuf *p=pbuf_alloc(PBUF_RAW,(u16_t)n,PBUF_RAM); if(!p) return;
    /* Rebase lwIP after sleep, without ticking through idle time. */
    if(!pt_busy()) sys_restart_timeouts();
    pbuf_take(p,b,n); if(interface.input(p,&interface)!=ERR_OK) pbuf_free(p);
}
void pt_answer(uint64_t token,const uint8_t *b,size_t n) {
    if(!active || n>65535) return;
    for(int i=0;i<CLIENTS;i++) { struct client *c=&clients[i]; if(c->pcb && c->pending && c->token==token) {
        if(!n) {abort_client(c);return;}
        c->pending=0;c->output=malloc(n+2);if(!c->output) {abort_client(c);return;}
        c->output[0]=(uint8_t)(n>>8);c->output[1]=(uint8_t)n;memcpy(c->output+2,b,n);c->length=n+2;c->offset=0;c->idle=0;flush(c);return;
    }}
}
void pt_tick(void) { if(initialized) sys_check_timeouts(); }
/* Connections, including closing and TIME-WAIT ones, need lwIP's 250 ms timers. */
int pt_busy(void) { return active && (tcp_active_pcbs || tcp_tw_pcbs); }
void pt_stop(void) { if(!active) return; for(int i=0;i<CLIENTS;i++) if(clients[i].pcb) abort_client(&clients[i]); tcp_close(listener);listener=NULL;active=0;context=NULL; }
