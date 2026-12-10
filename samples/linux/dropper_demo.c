/*
 * CHIMERA Demo-Safe Sample: dropper_demo
 * Matches Section 8 Demo Script (safe, self-written malware-like test binary).
 *
 * Static signals:
 *   - High-entropy XOR-encoded blob + tight XOR decode loop (CFG + data-flow finding)
 *   - Suspicious URL/IP string decoded at runtime and passed to connect()
 * Dynamic signals:
 *   - Writes /tmp/chimera_drop_x and executes a harmless child process (process tree)
 *   - Performs 18 TCP connection attempts to isolated fake host 10.13.37.1:4444
 *     within 60s -> triggers sliding-window threshold (> 15 connections / 60s)
 * Expected outcome: FULL coverage -> MALICIOUS.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* XOR-encoded "10.13.37.1" with key 0x5A */
static const unsigned char ENC_C2_IP[] = {
    0x6B, 0x6A, 0x74, 0x6B, 0x69, 0x74, 0x69, 0x6D, 0x74, 0x6B
};

/* Static URL indicator for static string extraction */
static const char *DEMO_URL = "http://c2.chimera-demo.invalid/beacon";

static void xor_decode(const unsigned char *in, size_t len, unsigned char key, char *out) {
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)(in[i] ^ key);
    }
    out[len] = '\0';
}

static void drop_and_spawn_child(void) {
    const char *drop_path = "/tmp/chimera_drop_x";
    FILE *fp = fopen(drop_path, "w");
    if (fp) {
        fprintf(fp, "#!/bin/sh\necho 'chimera demo child running'\nsleep 1\n");
        fclose(fp);
        chmod(drop_path, 0700);
    }
    pid_t pid = fork();
    if (pid == 0) {
        execl("/bin/sh", "sh", drop_path, (char *)NULL);
        _exit(0);
    } else if (pid > 0) {
        waitpid(pid, NULL, 0);
    }
}

int main(void) {
    char c2_ip[32];
    xor_decode(ENC_C2_IP, sizeof(ENC_C2_IP), 0x5A, c2_ip);
    printf("[dropper_demo] decoded target=%s url=%s\n", c2_ip, DEMO_URL);

    drop_and_spawn_child();

    /* 18 connection attempts inside 60s to trigger threshold (> 15 / 60s) */
    for (int i = 0; i < 18; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons(4444);
            inet_pton(AF_INET, c2_ip, &addr.sin_addr);
            (void)connect(sock, (struct sockaddr *)&addr, sizeof(addr));
            close(sock);
        }
        usleep(250000);
    }
    return 0;
}
