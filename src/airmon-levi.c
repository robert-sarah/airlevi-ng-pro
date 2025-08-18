#include "../include/common.h"
#include "../include/platform.h"
#include <linux/wireless.h>
#include <sys/types.h>
#include <ifaddrs.h>

// Function prototypes
void detect_chipset_and_capabilities(wireless_interface_t *iface);

typedef struct {
    char interface[IFNAMSIZ];
    char driver[32];
    char chipset[32];
    int monitor_capable;
    int in_monitor_mode;
} wireless_interface_t;

static wireless_interface_t interfaces[MAX_INTERFACES];
static int interface_count = 0;

void print_usage(const char *program) {
    print_airlevi_banner("AirMon-Levi - Monitor Mode Management");
    printf("Usage: %s <command> [interface]\n\n", program);
    printf("Commands:\n");
    printf("  start <interface>    - Enable monitor mode on interface\n");
    printf("  stop <interface>     - Disable monitor mode on interface\n");
    printf("  check               - Check wireless interfaces\n");
    printf("  list                - List all wireless interfaces\n");
    printf("  info                - Show system and interface info\n");
    printf("\nExamples:\n");
    printf("  %s start wlan0\n", program);
    printf("  %s stop wlan0mon\n", program);
    printf("  %s check\n", program);
    printf("  %s check\n", program);
}

int detect_wireless_interfaces(void) {
    struct ifaddrs *ifaddr, *ifa;
    int sock;
    struct iwreq wreq;
    
    interface_count = 0;
    
    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        return -1;
    }
    
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        freeifaddrs(ifaddr);
        return -1;
    }
    
    for (ifa = ifaddr; ifa != NULL && interface_count < MAX_INTERFACES; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;
        
        // Check if interface supports wireless extensions
        memset(&wreq, 0, sizeof(wreq));
        strncpy(wreq.ifr_name, ifa->ifa_name, IFNAMSIZ - 1);
        
        if (ioctl(sock, SIOCGIWNAME, &wreq) == 0) {
            wireless_interface_t *iface = &interfaces[interface_count];
            strncpy(iface->interface, ifa->ifa_name, IFNAMSIZ - 1);
            strncpy(iface->driver, wreq.u.name, 31);
            
            // Detect chipset and capabilities
            detect_chipset_and_capabilities(iface);
            interface_count++;
        }
    }
    
    close(sock);
    freeifaddrs(ifaddr);
    return interface_count;
}

void detect_chipset_and_capabilities(wireless_interface_t *iface) {
    char path[256];
    FILE *fp;
    
    // Try to read driver info from sysfs
    snprintf(path, sizeof(path), "/sys/class/net/%s/device/uevent", iface->interface);
    fp = fopen(path, "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "DRIVER=", 7) == 0) {
                strncpy(iface->driver, line + 7, 31);
                iface->driver[strcspn(iface->driver, "\n")] = 0;
                break;
            }
        }
        fclose(fp);
    }
    
    // Determine chipset based on driver
    if (strstr(iface->driver, "ath9k") || strstr(iface->driver, "ath5k")) {
        strcpy(iface->chipset, "Atheros");
        iface->monitor_capable = 1;
    } else if (strstr(iface->driver, "rt2800") || strstr(iface->driver, "rt73")) {
        strcpy(iface->chipset, "Ralink");
        iface->monitor_capable = 1;
    } else if (strstr(iface->driver, "rtl8187") || strstr(iface->driver, "rtl8192")) {
        strcpy(iface->chipset, "Realtek");
        iface->monitor_capable = 1;
    } else if (strstr(iface->driver, "iwlwifi")) {
        strcpy(iface->chipset, "Intel");
        iface->monitor_capable = 0; // Most Intel cards don't support monitor mode
    } else {
        strcpy(iface->chipset, "Unknown");
        iface->monitor_capable = 1; // Assume capable
    }
    
    // Check if already in monitor mode
    iface->in_monitor_mode = strstr(iface->interface, "mon") != NULL;
}

int set_monitor_mode(const char *interface, int enable) {
    char command[256];
    int result;
    
    if (enable) {
        // Bring interface down
        snprintf(command, sizeof(command), "ip link set %s down", interface);
        result = system(command);
        if (result != 0) {
            fprintf(stderr, "Failed to bring interface down\n");
            return -1;
        }
        
        // Set monitor mode
        snprintf(command, sizeof(command), "iw dev %s set type monitor", interface);
        result = system(command);
        if (result != 0) {
            fprintf(stderr, "Failed to set monitor mode\n");
            return -1;
        }
        
        // Bring interface up
        snprintf(command, sizeof(command), "ip link set %s up", interface);
        result = system(command);
        if (result != 0) {
            fprintf(stderr, "Failed to bring interface up\n");
            return -1;
        }
        
        printf("[+] Monitor mode enabled on %s\n", interface);
    } else {
        // Bring interface down
        snprintf(command, sizeof(command), "ip link set %s down", interface);
        system(command);
        
        // Set managed mode
        snprintf(command, sizeof(command), "iw dev %s set type managed", interface);
        result = system(command);
        if (result != 0) {
            fprintf(stderr, "Failed to set managed mode\n");
            return -1;
        }
        
        // Bring interface up
        snprintf(command, sizeof(command), "ip link set %s up", interface);
        system(command);
        
        printf("[+] Monitor mode disabled on %s\n", interface);
    }
    
    return 0;
}

void list_interfaces(void) {
    printf("\nInterface\tChipset\t\tDriver\t\tMonitor\tMode\n");
    printf("----------------------------------------------------------------\n");
    
    for (int i = 0; i < interface_count; i++) {
        wireless_interface_t *iface = &interfaces[i];
        printf("%-12s\t%-12s\t%-12s\t%s\t%s\n",
               iface->interface,
               iface->chipset,
               iface->driver,
               iface->monitor_capable ? "Yes" : "No",
               iface->in_monitor_mode ? "Monitor" : "Managed");
    }
    printf("\n");
}

void check_processes(void) {
    printf("[*] Checking for interfering processes...\n");
    
    const char *processes[] = {
        "NetworkManager", "wpa_supplicant", "dhclient", "avahi-daemon"
    };
    
    for (int i = 0; i < 4; i++) {
        char command[256];
        snprintf(command, sizeof(command), "pgrep %s > /dev/null 2>&1", processes[i]);
        if (system(command) == 0) {
            printf("[!] Found %s (PID: ", processes[i]);
            snprintf(command, sizeof(command), "pgrep %s", processes[i]);
            system(command);
            printf(")\n");
        }
    }
}

int main(int argc, char *argv[]) {
    if (!check_root_privileges()) {
        return 1;
    }
    
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    // Detect wireless interfaces
    if (detect_wireless_interfaces() < 0) {
        fprintf(stderr, "Failed to detect wireless interfaces\n");
        return 1;
    }
    
    if (strcmp(argv[1], "check") == 0) {
        printf("AirMon-Levi %s\n", AIRLEVI_VERSION);
        check_processes();
        list_interfaces();
        
    } else if (strcmp(argv[1], "list") == 0) {
        list_interfaces();
        
    } else if (strcmp(argv[1], "start") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Error: Interface name required\n");
            print_usage(argv[0]);
            return 1;
        }
        
        // Find interface
        int found = 0;
        for (int i = 0; i < interface_count; i++) {
            if (strcmp(interfaces[i].interface, argv[2]) == 0) {
                found = 1;
                if (!interfaces[i].monitor_capable) {
                    fprintf(stderr, "Warning: Interface may not support monitor mode\n");
                }
                break;
            }
        }
        
        if (!found) {
            fprintf(stderr, "Error: Interface %s not found\n", argv[2]);
            return 1;
        }
        
        if (set_monitor_mode(argv[2], 1) == 0) {
            printf("[+] Monitor mode enabled successfully\n");
            printf("[+] Interface: %s\n", argv[2]);
        } else {
            fprintf(stderr, "[-] Failed to enable monitor mode\n");
            return 1;
        }
        
    } else if (strcmp(argv[1], "stop") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Error: Interface name required\n");
            print_usage(argv[0]);
            return 1;
        }
        
        if (set_monitor_mode(argv[2], 0) == 0) {
            printf("[+] Monitor mode disabled successfully\n");
        } else {
            fprintf(stderr, "[-] Failed to disable monitor mode\n");
            return 1;
        }
        
    } else {
        fprintf(stderr, "Error: Unknown command '%s'\n", argv[1]);
        print_usage(argv[0]);
        return 1;
    }
    
    return 0;
}
