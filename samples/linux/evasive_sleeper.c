/*
 * CHIMERA Demo-Safe Sample: evasive_sleeper
 * Matches Section 8 Demo Script contrast case:
 *   - Checks x86_64 CPUID hypervisor bit (leaf 1, ECX bit 31)
 *   - Checks /sys/class/dmi/id/product_name for KVM/QEMU strings
 *   - Performs a delay and exits without malicious payload
 * Expected outcome: EVASION_SUSPECTED (0.3) -> INCONCLUSIVE (never LIKELY_BENIGN).
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int check_cpuid_hypervisor(void) {
#if defined(__x86_64__) || defined(__i386__)
    unsigned int eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid"
                     : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    return (int)((ecx >> 31) & 1U);
#else
    return 0;
#endif
}

static int check_dmi_vm_string(void) {
    FILE *fp = fopen("/sys/class/dmi/id/product_name", "r");
    if (!fp) return 0;
    char buf[128] = {0};
    if (fgets(buf, sizeof(buf), fp)) {
        fclose(fp);
        if (strstr(buf, "QEMU") || strstr(buf, "KVM") || strstr(buf, "VirtualBox")) {
            return 1;
        }
        return 0;
    }
    fclose(fp);
    return 0;
}

int main(void) {
    int hv = check_cpuid_hypervisor();
    int dmi = check_dmi_vm_string();
    if (hv || dmi) {
        sleep(2);
        return 0;
    }
    sleep(3);
    return 0;
}
