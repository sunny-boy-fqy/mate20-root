#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/un.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define DEFAULT_MESSAGE_SIZE 3776
#define DEFAULT_MESSAGES 64

static void print_slab_counts(const char *stage)
{
    FILE *file = fopen("/proc/slabinfo", "r");
    if (!file) {
        printf("[%s] open /proc/slabinfo: %s\n", stage, strerror(errno));
        return;
    }

    char line[512];
    while (fgets(line, sizeof(line), file)) {
        char name[64];
        unsigned active, total, object_size, objects_per_slab, pages_per_slab;
        if (sscanf(line, "%63s %u %u %u %u %u", name, &active, &total,
                   &object_size, &objects_per_slab, &pages_per_slab) != 6)
            continue;
        if (strstr(name, "kmalloc-4k") || !strcmp(name, "mm_struct"))
            printf("[%s] %-20s active=%u total=%u size=%u objs/slab=%u pages/slab=%u\n",
                   stage, name, active, total, object_size,
                   objects_per_slab, pages_per_slab);
    }
    fclose(file);
}

int main(int argc, char **argv)
{
    int message_size = argc > 1 ? atoi(argv[1]) : DEFAULT_MESSAGE_SIZE;
    int messages = argc > 2 ? atoi(argv[2]) : DEFAULT_MESSAGES;
    if (message_size < 1 || messages < 1) {
        fprintf(stderr, "usage: %s [message-size [messages]]\n", argv[0]);
        return 2;
    }

    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) < 0) {
        perror("socketpair");
        return 1;
    }
    int send_buffer = messages * (message_size + 256);
    if (setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF,
                   &send_buffer, sizeof(send_buffer)) < 0) {
        perror("setsockopt(SO_SNDBUF)");
        return 1;
    }

    unsigned char *payload = calloc((size_t)message_size, 1);
    if (!payload) {
        perror("calloc");
        return 1;
    }

    print_slab_counts("before");
    int sent = 0;
    for (; sent < messages; sent++) {
        ssize_t result = send(sockets[0], payload, (size_t)message_size, 0);
        if (result != message_size) {
            printf("[send] stopped at %d: result=%zd errno=%d (%s)\n",
                   sent, result, errno, strerror(errno));
            break;
        }
    }
    print_slab_counts("queued");
    printf("[probe] size=%d sent=%d\n", message_size, sent);

    for (int i = 0; i < sent; i++)
        if (recv(sockets[1], payload, (size_t)message_size, 0) != message_size)
            break;
    print_slab_counts("drained");
    close(sockets[0]);
    close(sockets[1]);
    free(payload);
    return sent == messages ? 0 : 1;
}
