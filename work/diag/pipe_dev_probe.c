#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
static void trysz(long want){
    int p[2]; if(pipe(p)){ printf("pipe failed %d\n",errno); return; }
    errno=0; int r=fcntl(p[0],F_SETPIPE_SZ,(int)want);
    printf("uid=%d F_SETPIPE_SZ(%ld) -> %d errno=%d (%s)\n",(int)getuid(),want,r,errno,strerror(errno));
    if(r>0){
        int slots=(r+4095)/4096;   /* pipe_buffer slots = pages */
        printf("   -> size=%d bytes, slots=%d, bufs_bytes=%d\n",r,slots,slots*40);
    }
    close(p[0]); close(p[1]);
}
int main(void){
    printf("pipe-max-size: "); fflush(stdout);
    int f=open("/proc/sys/fs/pipe-max-size",O_RDONLY); char b[64]="?";
    if(f>=0){ int n=read(f,b,63); if(n>0){b[n]=0; b[strcspn(b,"\n")]=0;} close(f);} 
    printf("%s\n",b);
    trysz(1<<20); trysz(1<<19); trysz(1<<18);
    return 0;
}
