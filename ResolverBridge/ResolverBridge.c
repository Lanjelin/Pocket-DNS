#include "ResolverBridge.h"
#include <unbound.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <arpa/inet.h>
#include <unistd.h>
/* In-flight lookups per context. Swift queues anything beyond this. */
#define LIMIT 128
#ifndef PR_TIMEOUT_SECONDS
#define PR_TIMEOUT_SECONDS 15
#endif
struct pending { struct pr_resolver *owner; int id, slot; uint64_t token; double deadline; void *user; pr_callback callback; };
struct pr_resolver { struct ub_ctx *ctx; struct pending *pending[LIMIT]; };
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void finish(void *data, int error, struct ub_result *result) {
 struct pending *p = data;
 p->owner->pending[p->slot] = NULL;
 p->callback(p->user, p->token, error, result ? result->answer_packet : NULL,
 result ? result->answer_len : 0, result ? result->secure : 0, result ? result->bogus : 0);
 if (result) ub_resolve_free(result);
 free(p);
}
pr_resolver *pr_create(const char *anchors, char *error, size_t length) {
 return pr_create_network(anchors,1,0,NULL,error,length);
}
static int valid_prefix(const char *prefix) {
 if(!prefix) return 1;
 const char *slash=strchr(prefix,'/'); if(!slash || slash==prefix || strlen(prefix)>=64) return 0;
 char address[64]={0};memcpy(address,prefix,(size_t)(slash-prefix));
 char *end=NULL;long bits=strtol(slash+1,&end,10);
 if(end==slash+1 || *end || !(bits==32 || bits==40 || bits==48 || bits==56 || bits==64 || bits==96)) return 0;
 struct in6_addr a;if(inet_pton(AF_INET6,address,&a)!=1 || IN6_IS_ADDR_UNSPECIFIED(&a) || IN6_IS_ADDR_MULTICAST(&a) || IN6_IS_ADDR_LINKLOCAL(&a) || IN6_IS_ADDR_V4MAPPED(&a)) return 0;
 for(int i=(int)bits/8;i<16;i++) if(a.s6_addr[i]) return 0;
 return 1;
}
pr_resolver *pr_create_network(const char *anchors,int ipv4,int ipv6,const char *prefix,char *error,size_t length) {
 if((ipv4!=0 && ipv4!=1) || (ipv6!=0 && ipv6!=1) || (!ipv4 && !ipv6) || (prefix && (!ipv6 || ipv4)) || !valid_prefix(prefix)) {
  snprintf(error,length,"Invalid recursive egress configuration");return NULL;
 }
 pr_resolver *r = calloc(1, sizeof(*r));
 if (!r) { snprintf(error,length,"Out of memory"); return NULL; }
 r->ctx = ub_ctx_create();
 if (!r->ctx) { snprintf(error,length,"Could not create Unbound context"); free(r); return NULL; }
 const char *opts[][2] = {{"module-config:","validator iterator"},{"msg-cache-size:","2m"},{"rrset-cache-size:","4m"},{"key-cache-size:","1m"},{"neg-cache-size:","1m"},{"outgoing-range:","64"},{"num-queries-per-thread:","128"},{"edns-buffer-size:","1232"},{"harden-dnssec-stripped:","yes"}};
 int e = 0;
 for (size_t i=0; i<sizeof(opts)/sizeof(opts[0]); i++) if ((e=ub_ctx_set_option(r->ctx,opts[i][0],opts[i][1]))) goto fail;
 const char *network[][2]={{"do-ip4:",ipv4?"yes":"no"},{"do-ip6:",ipv6?"yes":"no"},
 {"prefer-ip4:",ipv4 && ipv6?"yes":"no"},{"prefer-ip6:",!ipv4 && ipv6?"yes":"no"}};
 for(size_t i=0;i<sizeof(network)/sizeof(network[0]);i++) if((e=ub_ctx_set_option(r->ctx,network[i][0],network[i][1]))) goto fail;
 if(prefix) {
  /* libunbound 1.26.3's option setter omits NAT64 although its file parser
     supports it. Use a private transient config, never resolv.conf or an
     upstream forwarder. mkstemp is mode 0600; prefix is validated above. */
  const char *tmp=getenv("TMPDIR");if(!tmp) tmp="/tmp";
  char path[4096];int n=snprintf(path,sizeof(path),"%s/pocket-nat64-XXXXXX",tmp);
  if(n<0 || (size_t)n>=sizeof(path)) {e=UB_INITFAIL;goto fail;}
  int fd=mkstemp(path);if(fd<0) {e=UB_INITFAIL;goto fail;}
  FILE *f=fdopen(fd,"w");if(!f) {close(fd);unlink(path);e=UB_INITFAIL;goto fail;}
  int wrote=fprintf(f,"server:\n do-nat64: yes\n nat64-prefix: %s\n",prefix);
  int closed=fclose(f);
  if(wrote<0 || closed!=0) {unlink(path);e=UB_INITFAIL;goto fail;}
  e=ub_ctx_config(r->ctx,path);unlink(path);if(e) goto fail;
 }
 if ((e=ub_ctx_add_ta_file(r->ctx,anchors))) goto fail;
 if ((e=ub_ctx_async(r->ctx,1))) goto fail;
 return r;
fail:
 snprintf(error,length,"Unbound: %s",ub_strerror(e)); ub_ctx_delete(r->ctx); free(r); return NULL;
}
int pr_submit(pr_resolver *r, const char *name, int type, uint64_t token, void *user, pr_callback callback) {
 return pr_submit_budget(r,name,type,token,user,callback,PR_TIMEOUT_SECONDS);
}
int pr_submit_budget(pr_resolver *r, const char *name, int type, uint64_t token, void *user, pr_callback callback, double seconds) {
 if(seconds<=0) return -102;
 int slot=0; while(slot<LIMIT && r->pending[slot]) slot++;
 if (slot==LIMIT) return -100;
 struct pending *p=calloc(1,sizeof(*p)); if(!p) return -101;
 p->owner=r; p->slot=slot; p->token=token; p->user=user; p->callback=callback; p->deadline=now()+seconds;
 r->pending[slot]=p;
 int e=ub_resolve_async(r->ctx,name,type,1,p,finish,&p->id);
 if(e) { r->pending[slot]=NULL; free(p); } return e;
}
void pr_poll(pr_resolver *r) {
 if(ub_poll(r->ctx)) ub_process(r->ctx);
 double t=now();
 for(int i=0;i<LIMIT;i++) { struct pending *p=r->pending[i]; if(p && p->deadline<t && ub_cancel(r->ctx,p->id)==0) finish(p,-102,NULL); }
}
void pr_destroy(pr_resolver *r) {
 if(!r) return;
 // Callbacks execute only during ub_process on the owning serial queue.
 ub_ctx_delete(r->ctx);
 for(int i=0;i<LIMIT;i++) if(r->pending[i]) finish(r->pending[i],-103,NULL);
 free(r);
}
const char *pr_version(void) { return ub_version(); }
int pr_capacity(void) { return LIMIT; }
int pr_fd(pr_resolver *r) { return ub_fd(r->ctx); }
