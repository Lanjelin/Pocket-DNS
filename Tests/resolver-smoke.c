#include "ResolverBridge.h"
#include <stdio.h>
#include <unistd.h>
#include <time.h>
#include <string.h>
static int remaining=3, failures=0;
static void answer(void *user, uint64_t token, int error, const uint8_t *wire, size_t size, int secure, int bogus) {
 const char *name=user;
 int pass=error==0 && (token==3 ? bogus : size>12 && !bogus && (token==1 || secure));
 printf("%s: %s; error=%d bytes=%zu secure=%d bogus=%d\n",name,pass?"PASS":"FAIL",error,size,secure,bogus);
 if(!pass) failures++;
 remaining--;
}
int main(int argc,char **argv) {
 if(argc<2 || argc>3) return 2;
 const char *mode=argc==3?argv[2]:"ipv4";
 int ip4=strcmp(mode,"ipv6")!=0, ip6=strcmp(mode,"ipv4")!=0;
 char error[256]={0}; pr_resolver *r=pr_create_network(argv[1],ip4,ip6,NULL,error,sizeof(error));
 if(!r) { fprintf(stderr,"%s\n",error); return 1; }
 printf("Unbound %s: direct recursion (%s); no resolv.conf or forwarder loaded\n",pr_version(),mode);
 const char *names[]={"example.com.","dnssec.works.","dnssec-failed.org."};
 for(int i=0;i<3;i++) if(pr_submit(r,names[i],1,i+1,(void*)names[i],answer)) { failures++; remaining--; }
 for(int i=0;i<1500 && remaining;i++) { pr_poll(r); usleep(50000); }
 if(remaining) { fprintf(stderr,"Unfinished queries: %d\n",remaining); failures++; }
 pr_destroy(r);
 return failures?1:0;
}
