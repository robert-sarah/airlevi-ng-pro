#include "../../include/common.h"
#include "../../include/platform.h"

volatile int running = 1;
int verbose_mode = 0;

void print_airlevi_banner(const char *tool_name) {
    printf(AIRLEVI_BANNER, AIRLEVI_VERSION);
    printf("[*] Tool: %s\n", tool_name);
    printf("[*] Build: %s %s\n", __DATE__, __TIME__);
    printf("[*] Platform: %s\n", get_platform_name());
    printf("════════════════════════════════════════════════════════════════\n\n");
}

void print_mac(const unsigned char *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x", 
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void mac_to_string(const unsigned char *mac, char *str) {
    sprintf(str, "%02x:%02x:%02x:%02x:%02x:%02x", 
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int string_to_mac(const char *str, unsigned char *mac) {
    int values[6];
    if (sscanf(str, "%x:%x:%x:%x:%x:%x", 
               &values[0], &values[1], &values[2], 
               &values[3], &values[4], &values[5]) == 6) {
        for (int i = 0; i < 6; i++) {
            mac[i] = (unsigned char)values[i];
        }
        return 1;
    }
    return 0;
}

void print_hex(const unsigned char *data, int len) {
    for (int i = 0; i < len; i++) {
        printf("%02x", data[i]);
        if ((i + 1) % 16 == 0) printf("\n");
        else if ((i + 1) % 8 == 0) printf("  ");
        else printf(" ");
    }
    if (len % 16 != 0) printf("\n");
}

int is_valid_mac(const unsigned char *mac) {
    // Check for all zeros or all 0xFF
    int all_zero = 1, all_ff = 1;
    for (int i = 0; i < MAC_ADDR_LEN; i++) {
        if (mac[i] != 0x00) all_zero = 0;
        if (mac[i] != 0xFF) all_ff = 0;
    }
    return !(all_zero || all_ff);
}

void get_timestamp(char *buffer, size_t size) {
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    strftime(buffer, size, "%Y-%m-%d %H:%M:%S", tm_info);
}

int check_root_privileges(void) {
    if (geteuid() != 0) {
        fprintf(stderr, "Error: This program requires root privileges.\n");
        fprintf(stderr, "Please run with sudo or as root.\n");
        return 0;
    }
    return 1;
}

void signal_handler(int sig) {
    switch (sig) {
        case SIGINT:
        case SIGTERM:
            printf("\n[+] Caught signal %d, cleaning up...\n", sig);
            running = 0;
            break;
        default:
            break;
    }
}

void cleanup_and_exit(int code) {
    printf("\n[+] Cleaning up and exiting...\n");
    exit(code);
}

void print_system_info(void) {
    system_info_t sys_info;
    if (get_system_info(&sys_info) == 0) {
        printf("[*] System: %s %s\n", sys_info.os_name, sys_info.os_version);
        printf("[*] CPU: %s (%d cores)\n", sys_info.cpu_model, sys_info.cpu_cores);
        printf("[*] Memory: %.1f GB\n", sys_info.total_memory / (1024.0 * 1024.0 * 1024.0));
    }
}

void print_performance_stats(void) {
    printf("\n[*] Performance Statistics:\n");
    printf("    - Packets/sec: Variable based on traffic\n");
    printf("    - Memory usage: Optimized for real-time processing\n");
    printf("    - CPU affinity: Enabled for critical threads\n");
}
