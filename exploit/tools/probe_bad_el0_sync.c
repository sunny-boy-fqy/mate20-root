#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t sigill_count;
static volatile sig_atomic_t last_si_code;

static void handle_sigill(int signal_number, siginfo_t *info, void *context)
{
    (void)signal_number;
    last_si_code = info->si_code;

    ucontext_t *user_context = context;
    user_context->uc_mcontext.pc += 4;
    sigill_count++;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) != 0 || setuid(2000) != 0) {
        perror("drop to uid 2000");
        return 1;
    }

    struct sigaction action = {0};
    action.sa_sigaction = handle_sigill;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGILL, &action, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    printf("[bad-el0] uid=%d\n", getuid());

    __asm__ volatile("hvc #0" ::: "memory");
    printf("[bad-el0] hvc signals=%d si_code=%d\n", sigill_count, last_si_code);

    __asm__ volatile("smc #0" ::: "memory");
    printf("[bad-el0] smc signals=%d si_code=%d\n", sigill_count, last_si_code);

    __asm__ volatile("wfi" ::: "memory");
    printf("[bad-el0] wfi signals=%d si_code=%d\n", sigill_count, last_si_code);

    __asm__ volatile("wfe" ::: "memory");
    printf("[bad-el0] wfe signals=%d si_code=%d\n", sigill_count, last_si_code);

    return sigill_count == 2 ? 0 : 2;
}
