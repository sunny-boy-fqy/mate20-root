#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#ifndef MCAST_JOIN_SOURCE_GROUP
#define MCAST_JOIN_SOURCE_GROUP 46
#define MCAST_LEAVE_SOURCE_GROUP 47
#define MCAST_JOIN_GROUP 44
#define MCAST_LEAVE_GROUP 43
#endif
int main(void){
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    printf("uid=%d socket -> %d errno=%d\n", (int)getuid(), fd, errno);
    if (fd < 0) return 1;
    static unsigned char buf[0x108];
    int names[4] = {MCAST_JOIN_GROUP, MCAST_LEAVE_GROUP, MCAST_JOIN_SOURCE_GROUP, MCAST_LEAVE_SOURCE_GROUP};
    for (int i = 0; i < 4; i++) {
        errno = 0;
        int r = setsockopt(fd, IPPROTO_IP, names[i], buf, 0x108);
        printf("setsockopt(optname=%d, len=0x108) -> %d errno=%d (%s)\n",
               names[i], r, errno, strerror(errno));
    }
    close(fd);
    return 0;
}
