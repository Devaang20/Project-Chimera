/*
 * CHIMERA Demo-Safe Sample: benign_util
 * Expected outcome: FULL coverage -> LIKELY_BENIGN.
 * Performs harmless local computation and writes a small status file in /tmp.
 */
#include <stdio.h>
#include <unistd.h>

int main(void) {
    FILE *fp = fopen("/tmp/chimera_benign_report.txt", "w");
    if (fp) {
        for (int i = 1; i <= 5; i++) {
            fprintf(fp, "iteration=%d sum=%d\n", i, i * (i + 1) / 2);
            fflush(fp);
            sleep(1);
        }
        fclose(fp);
    }
    puts("benign_util completed cleanly");
    return 0;
}
