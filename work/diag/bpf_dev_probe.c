#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
static int bpf(int c, union bpf_attr *a){ return syscall(__NR_bpf, c, a, sizeof *a); }
int main(void){
    union bpf_attr a; memset(&a,0,sizeof a);
    a.map_type=BPF_MAP_TYPE_ARRAY; a.key_size=4; a.value_size=32576; a.max_entries=1;
    errno=0; int fd=bpf(BPF_MAP_CREATE,&a);
    printf("uid=%d BPF_MAP_CREATE(32576) -> %d errno=%d (%s)\n",(int)getuid(),fd,errno,strerror(errno));
    if(fd>=0){
        uint32_t k=0; static char v[32576]; union bpf_attr b; memset(&b,0,sizeof b);
        b.map_fd=fd; b.key=(uint64_t)(unsigned long)&k; b.value=(uint64_t)(unsigned long)v;
        errno=0; int r=bpf(BPF_MAP_LOOKUP_ELEM,&b);
        printf("BPF_MAP_LOOKUP_ELEM -> %d errno=%d (%s)\n",r,errno,strerror(errno));
        close(fd);
        printf("DEV-BPF-READBACK %s\n", r==0?"AVAILABLE":"LOOKUP-FAIL");
    } else {
        printf("DEV-BPF-READBACK UNAVAILABLE\n");
    }
    return 0;
}
