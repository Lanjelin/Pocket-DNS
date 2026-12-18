#include "NAT64.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>
static void synth(uint8_t out[16],int bits,int last) {
 memset(out,0,16);out[0]=0x20;out[1]=1;out[2]=0x0d;out[3]=0xb8;
 int o=bits/8;uint8_t v4[]={192,0,0,(uint8_t)last};
 for(int i=0;i<4;i++) {if(o==8)o++;out[o++]=v4[i];}
}
int main(void) {
 const int lengths[]={32,40,48,56,64,96};char text[80];
 for(int i=0;i<6;i++) {
  uint8_t a[16],b[16];synth(a,lengths[i],170);synth(b,lengths[i],171);
  assert(pr_nat64_extract(a,b,text,sizeof(text))==1);
  char suffix[8];snprintf(suffix,sizeof(suffix),"/%d",lengths[i]);assert(strstr(text,suffix));
  b[0]^=1;assert(!pr_nat64_extract(a,b,text,sizeof(text)));b[0]^=1;
  assert(!pr_nat64_extract(a,a,text,sizeof(text)));
  assert(!pr_nat64_extract(a,b,text,2));
 }
 uint8_t a[16]={0},b[16]={0};a[10]=b[10]=255;a[11]=b[11]=255;a[12]=b[12]=192;a[15]=170;b[15]=171;
 assert(!pr_nat64_extract(a,b,text,sizeof(text)));
 memset(a,0,16);memset(b,0,16);assert(!pr_nat64_extract(a,b,text,sizeof(text)));
 assert(!pr_nat64_extract(NULL,b,text,sizeof(text)));
 puts("NAT64: all six RFC6052 lengths, mismatches, mapped/zero addresses and bounds PASS");
 return 0;
}
