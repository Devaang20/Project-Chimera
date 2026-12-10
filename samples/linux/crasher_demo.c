/*
 * CHIMERA Demo-Safe Sample: crasher_demo
 * Deliberately triggers SIGSEGV to verify CRASHED (0.5) coverage classification
 * and ensure crashed runs are marked INCONCLUSIVE, never LIKELY_BENIGN.
 */
#include <signal.h>
#include <unistd.h>

int main(void) {
    sleep(1);
    raise(SIGSEGV);
    return 0;
}
