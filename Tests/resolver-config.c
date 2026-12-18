/* Test-only inclusion permits inspecting the real libunbound context options. */
#include "../ResolverBridge/ResolverBridge.c"
#include <assert.h>
static void option(pr_resolver *r,const char *key,const char *expected) {
 char *value=NULL;assert(ub_ctx_get_option(r->ctx,key,&value)==0);assert(value);
 if(strcmp(value,expected)) {fprintf(stderr,"%s expected %s got %s\n",key,expected,value);abort();}free(value);
}
int main(int argc,char **argv) {
 assert(argc==2);char error[256];
 for(int a=0;a<=1;a++) for(int b=0;b<=1;b++) {
  pr_resolver *r=pr_create_network(argv[1],a,b,NULL,error,sizeof(error));
  if(!a && !b) {assert(!r);continue;}if(!r) fprintf(stderr,"%s\n",error);assert(r);
  option(r,"do-ip4:",a?"yes":"no");option(r,"do-ip6:",b?"yes":"no");
  option(r,"prefer-ip4:",a&&b?"yes":"no");option(r,"prefer-ip6:",!a&&b?"yes":"no");
  pr_destroy(r);
 }
 pr_resolver *r=pr_create_network(argv[1],0,1,"64:ff9b::/96",error,sizeof(error));assert(r);
 pr_destroy(r);
 const char *bad[]={"bad","64:ff9b::/95","64:ff9b::1/96","::ffff:0:0/96","fe80::/64","ff00::/32","64:ff9b::/96\nserver:",""};
 for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++) assert(!pr_create_network(argv[1],0,1,bad[i],error,sizeof(error)));
 assert(!pr_create_network(argv[1],1,0,"64:ff9b::/96",error,sizeof(error)));
 assert(!pr_create_network(argv[1],1,1,"64:ff9b::/96",error,sizeof(error)));
 assert(!pr_create_network(argv[1],2,0,NULL,error,sizeof(error)));
 puts("Actual libunbound egress options + prefix/config rejection PASS");
 return 0;
}
