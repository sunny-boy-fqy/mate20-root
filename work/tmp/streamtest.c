#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/mman.h>
static long zfield(const char *name){
  FILE *f=fopen("/proc/zoneinfo","r"); if(!f) return -2;
  char line[256]; long val=-1;
  while(fgets(line,sizeof line,f)){
    char key[128]; long v;
    if(sscanf(line," %127s %ld",key,&v)==2 && strcmp(key,name)==0){ val=v; break; }
  }
  fclose(f); return val;
}
int main(void){
  int sv[2]; if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)){perror("socketpair");return 1;}
  int b=8<<20; setsockopt(sv[0],SOL_SOCKET,SO_SNDBUF,&b,sizeof b);
  setsockopt(sv[1],SOL_SOCKET,SO_RCVBUF,&b,sizeof b);
  int gs=0; socklen_t sl=4; getsockopt(sv[0],SOL_SOCKET,SO_SNDBUF,&gs,&sl);
  size_t len=36544; unsigned char *buf=malloc(len); for(size_t i=0;i<len;i++) buf[i]=(unsigned char)i;
  long s0=zfield("nr_skb_pages");
  ssize_t r=send(sv[0],buf,len,MSG_DONTWAIT);
  long s1=zfield("nr_skb_pages");
  printf("sndbuf=%d send=%zd errno=%d nr_skb %ld->%ld\n",gs,r,errno,s0,s1);
  unsigned char *rb=malloc(len); memset(rb,0,len);
  ssize_t p=recv(sv[1],rb,len,MSG_PEEK|MSG_DONTWAIT);
  printf("peek=%zd errno=%d match=%d\n",p,errno,p==(ssize_t)len && memcmp(rb,buf,len)==0);
  int op=open("/proc/self/mem",O_PATH|O_CLOEXEC);
  printf("opath mem fd=%d errno=%d\n",op,errno);
  if(op>=0) close(op);
  close(sv[1]); close(sv[0]);
  /* R7 DGRAM 3776B + SO_PEEK_OFF preflight */
  int dv[2];
  if(socketpair(AF_UNIX,SOCK_DGRAM,0,dv)){perror("dgram pair"); return 1;}
  setsockopt(dv[0],SOL_SOCKET,SO_SNDBUF,&b,sizeof b);
  setsockopt(dv[0],SOL_SOCKET,SO_RCVBUF,&b,sizeof b);
  setsockopt(dv[1],SOL_SOCKET,SO_SNDBUF,&b,sizeof b);
  setsockopt(dv[1],SOL_SOCKET,SO_RCVBUF,&b,sizeof b);
  int dgs=0; socklen_t dsl=4; getsockopt(dv[0],SOL_SOCKET,SO_SNDBUF,&dgs,&dsl);
  unsigned char dmsg[3][3776];
  memset(dmsg,0,sizeof(dmsg));
  for(int i=0;i<3;i++){ dmsg[i][0]=(unsigned char)(i+1); dmsg[i][3775]=(unsigned char)(0x10+i); }
  int dsent=0;
  for(int i=0;i<3;i++){ ssize_t r3=send(dv[0],dmsg[i],3776,MSG_DONTWAIT); if(r3==3776) dsent++; }
  unsigned char drb[3776];
  int poff=3776;
  setsockopt(dv[1],SOL_SOCKET,SO_PEEK_OFF,&poff,sizeof poff);
  memset(drb,0,sizeof drb);
  ssize_t dp2=recv(dv[1],drb,sizeof drb,MSG_PEEK|MSG_DONTWAIT);
  int m2=(dp2==3776 && drb[0]==2 && drb[3775]==0x11);
  poff=0;
  setsockopt(dv[1],SOL_SOCKET,SO_PEEK_OFF,&poff,sizeof poff);
  memset(drb,0,sizeof drb);
  ssize_t dp1=recv(dv[1],drb,sizeof drb,MSG_PEEK|MSG_DONTWAIT);
  int m1=(dp1==3776 && drb[0]==1 && drb[3775]==0x10);
  int qok=1; unsigned char cbuf[3776];
  for(int i=1;i<=3;i++){
    ssize_t cr=recv(dv[1],cbuf,sizeof cbuf,MSG_DONTWAIT);
    if(cr!=3776 || cbuf[0]!=(unsigned char)i) qok=0;
  }
  printf("dgram sndbuf=%d send=%d peek2=%zd match2=%d peek1=%zd match1=%d queue_ok=%d\n",
         dgs,dsent,dp2,m2,dp1,m1,qok);
  close(dv[1]); close(dv[0]);
  return 0;
}
