#include "ResolverBridge.h"
#include <unbound.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <string.h>
#define LIMIT 32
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
 pr_resolver *r = calloc(1, sizeof(*r));
 if (!r) { snprintf(error,length,"Out of memory"); return NULL; }
 r->ctx = ub_ctx_create();
 if (!r->ctx) { snprintf(error,length,"Could not create Unbound context"); free(r); return NULL; }
 const char *opts[][2] = {{"module-config:","validator iterator"},{"msg-cache-size:","2m"},{"rrset-cache-size:","4m"},{"key-cache-size:","1m"},{"neg-cache-size:","1m"},{"outgoing-range:","64"},{"num-queries-per-thread:","32"},{"edns-buffer-size:","1232"},{"do-ip6:","no"},{"harden-dnssec-stripped:","yes"}};
 int e = 0;
 for (size_t i=0; i<sizeof(opts)/sizeof(opts[0]); i++) if ((e=ub_ctx_set_option(r->ctx,opts[i][0],opts[i][1]))) goto fail;
 if ((e=ub_ctx_add_ta_file(r->ctx,anchors))) goto fail;
 if ((e=ub_ctx_async(r->ctx,1))) goto fail;
 return r;
fail:
 snprintf(error,length,"Unbound: %s",ub_strerror(e)); ub_ctx_delete(r->ctx); free(r); return NULL;
}
int pr_submit(pr_resolver *r, const char *name, int type, uint64_t token, void *user, pr_callback callback) {
 int slot=0; while(slot<LIMIT && r->pending[slot]) slot++;
 if (slot==LIMIT) return -100;
 struct pending *p=calloc(1,sizeof(*p)); if(!p) return -101;
 p->owner=r; p->slot=slot; p->token=token; p->user=user; p->callback=callback; p->deadline=now()+PR_TIMEOUT_SECONDS;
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
