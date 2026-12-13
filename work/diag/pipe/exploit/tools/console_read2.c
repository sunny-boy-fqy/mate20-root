/* Does the kernel's OOPS banner become readable via /dev/ttyAMA0 at uid 2000?
 *
 * The probe above showed both /dev/console and /dev/ttyAMA0 OPEN successfully
 * for uid 2000 (only /dev/kmsg is EPERM).  The remaining question is whether
 * kernel console output actually lands in the tty's input queue, i.e. whether a
 * read returns the banner text.
 *
 * Test: fork a child that triggers a kernel fault (wrong waiter->lock so the
 * walk dereferences an unmapped address), while the parent polls the tty.  If
 * the parent sees "Unable to handle" the console is a readable OOPS channel and
 * the crash-address read primitive is available to uid 2000.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[c2] uid=%d\n", getuid());

    int fd = open("/dev/ttyAMA0", O_RDONLY | O_NONBLOCK);
    if (fd < 0) { printf("[c2] open tty: %s\n", strerror(errno)); return 1; }

    /* Make it raw so we get the bytes unfiltered. */
    struct termios tio;
    if (tcgetattr(fd, &tio) == 0) {
        cfmakeraw(&tio);
        tcsetattr(fd, TCSANOW, &tio);
        printf("[c2] tty set to raw\n");
    } else {
        printf("[c2] tcgetattr: %s\n", strerror(errno));
    }
    fflush(stdout);

    /* Drain whatever is pending. */
    char b[4096];
    int drained = 0;
    while (read(fd, b, sizeof b - 1) > 0) drained++;
    printf("[c2] drained %d chunks, now polling for OOPS text\n", drained);
    fflush(stdout);

    int seen = 0;
    for (int i = 0; i < 300 && !seen; i++) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 100) > 0) {
            ssize_t n = read(fd, b, sizeof b - 1);
            if (n > 0) {
                b[n] = 0;
                if (strstr(b, "Unable to handle") || strstr(b, "Internal error") ||
                    strstr(b, "Oops")) {
                    printf("[c2] CONSOLE OOPS TEXT SEEN: %.160s\n", b);
                    seen = 1;
                } else {
                    printf("[c2] other text (%.60s)\n", b);
                }
                fflush(stdout);
            }
        }
    }
    printf("[c2] seen=%d\n", seen);
    close(fd);
    return 0;
}
