#include "../../include/platform.h"
#include <sys/utsname.h>
#include <sys/stat.h>
#include <dirent.h>

static int platform_detected = 0;
static int current_platform = 0;

int detect_platform(void) {
    if (platform_detected) return current_platform;
    
    struct utsname sys_info;
    if (uname(&sys_info) == 0) {
        if (strcmp(sys_info.sysname, "Linux") == 0) {
            current_platform = 1; // Linux
        } else if (strcmp(sys_info.sysname, "Darwin") == 0) {
            current_platform = 2; // macOS
        }
    }
    
    platform_detected = 1;
    return current_platform;
}

int get_enhanced_interface_info(const char *interface, enhanced_interface_t *info) {
    memset(info, 0, sizeof(enhanced_interface_t));
    strncpy(info->interface, interface, IFNAMSIZ - 1);
    
    int platform = detect_platform();
    
#ifdef PLATFORM_LINUX
    if (platform == 1) {
        return netlink_get_interface_info(interface, info);
    }
#endif

#ifdef PLATFORM_MACOS
    if (platform == 2) {
        return iokit_get_interface_info(interface, info);
    }
#endif

    return -1;
}

int get_system_info(system_info_t *info) {
    memset(info, 0, sizeof(system_info_t));
    
    // Get CPU count
    info->cpu_count = get_cpu_count();
    
    // Get load average
    if (getloadavg(info->load_average, 3) == -1) {
        memset(info->load_average, 0, sizeof(info->load_average));
    }
    
    // Get memory info
    FILE *fp = fopen("/proc/meminfo", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "MemTotal:", 9) == 0) {
                sscanf(line + 9, "%lu", &info->memory_total);
                info->memory_total *= 1024; // Convert from KB to bytes
            } else if (strncmp(line, "MemFree:", 8) == 0) {
                sscanf(line + 8, "%lu", &info->memory_free);
                info->memory_free *= 1024;
            } else if (strncmp(line, "MemAvailable:", 13) == 0) {
                unsigned long available;
                sscanf(line + 13, "%lu", &available);
                info->memory_used = info->memory_total - (available * 1024);
            }
        }
        fclose(fp);
    }
    
    // Get uptime
    fp = fopen("/proc/uptime", "r");
    if (fp) {
        double uptime_seconds;
        if (fscanf(fp, "%lf", &uptime_seconds) == 1) {
            info->uptime = (time_t)uptime_seconds;
        }
        fclose(fp);
    }
    
    return 0;
}

int get_cpu_count(void) {
#ifdef _SC_NPROCESSORS_ONLN
    return sysconf(_SC_NPROCESSORS_ONLN);
#else
    return 1;
#endif
}

int set_cpu_affinity(int cpu_mask) {
#ifdef PLATFORM_LINUX
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    
    for (int i = 0; i < get_cpu_count(); i++) {
        if (cpu_mask & (1 << i)) {
            CPU_SET(i, &cpuset);
        }
    }
    
    return sched_setaffinity(0, sizeof(cpuset), &cpuset);
#else
    return -1; // Not supported on this platform
#endif
}

int enable_high_priority(void) {
#ifdef PLATFORM_LINUX
    // Set real-time priority
    struct sched_param param;
    param.sched_priority = sched_get_priority_max(SCHED_FIFO);
    
    if (sched_setscheduler(0, SCHED_FIFO, &param) == 0) {
        return 0;
    }
    
    // Fallback to nice priority
    if (setpriority(PRIO_PROCESS, 0, -20) == 0) {
        return 0;
    }
#endif
    
    return -1;
}

int optimize_for_performance(void) {
    int result = 0;
    
    // Enable high priority
    if (enable_high_priority() == 0) {
        if (verbose_mode) {
            printf("[+] High priority scheduling enabled\n");
        }
    }
    
    // Set CPU affinity to use all cores
    int cpu_count = get_cpu_count();
    int cpu_mask = (1 << cpu_count) - 1;
    if (set_cpu_affinity(cpu_mask) == 0) {
        if (verbose_mode) {
            printf("[+] CPU affinity set to use %d cores\n", cpu_count);
        }
    }
    
#ifdef PLATFORM_LINUX
    // Disable CPU frequency scaling
    system("echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null 2>&1");
    
    // Increase network buffer sizes
    system("echo 134217728 | sudo tee /proc/sys/net/core/rmem_max > /dev/null 2>&1");
    system("echo 134217728 | sudo tee /proc/sys/net/core/wmem_max > /dev/null 2>&1");
#endif
    
    return result;
}

int setup_packet_filter(pcap_t *handle, const char *filter_expr) {
    struct bpf_program filter;
    bpf_u_int32 net, mask;
    
    if (pcap_lookupnet(pcap_get_selectable_fd(handle), &net, &mask, NULL) == -1) {
        net = 0;
        mask = 0;
    }
    
    if (pcap_compile(handle, &filter, filter_expr, 1, net) == -1) {
        fprintf(stderr, "Error compiling filter: %s\n", pcap_geterr(handle));
        return -1;
    }
    
    if (pcap_setfilter(handle, &filter) == -1) {
        fprintf(stderr, "Error setting filter: %s\n", pcap_geterr(handle));
        pcap_freecode(&filter);
        return -1;
    }
    
    pcap_freecode(&filter);
    return 0;
}

#ifdef PLATFORM_LINUX
int netlink_get_interface_info(const char *interface, enhanced_interface_t *info) {
    char path[256];
    FILE *fp;
    
    // Get driver info from sysfs
    snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver", interface);
    if (readlink(path, info->driver, sizeof(info->driver) - 1) > 0) {
        char *driver_name = strrchr(info->driver, '/');
        if (driver_name) {
            memmove(info->driver, driver_name + 1, strlen(driver_name));
        }
    }
    
    // Get MAC address
    snprintf(path, sizeof(path), "/sys/class/net/%s/address", interface);
    fp = fopen(path, "r");
    if (fp) {
        if (fgets(info->mac_address, sizeof(info->mac_address), fp)) {
            info->mac_address[strcspn(info->mac_address, "\n")] = 0;
        }
        fclose(fp);
    }
    
    // Get wireless stats
    proc_get_wireless_stats(interface, &info->link_quality, &info->signal_level, &info->noise_level);
    
    // Get packet statistics
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_packets", interface);
    fp = fopen(path, "r");
    if (fp) {
        fscanf(fp, "%lu", &info->rx_packets);
        fclose(fp);
    }
    
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_packets", interface);
    fp = fopen(path, "r");
    if (fp) {
        fscanf(fp, "%lu", &info->tx_packets);
        fclose(fp);
    }
    
    info->last_update = time(NULL);
    return 0;
}

int proc_get_wireless_stats(const char *interface, int *quality, int *signal, int *noise) {
    FILE *fp = fopen(PROC_NET_WIRELESS, "r");
    if (!fp) return -1;
    
    char line[256];
    // Skip header lines
    fgets(line, sizeof(line), fp);
    fgets(line, sizeof(line), fp);
    
    while (fgets(line, sizeof(line), fp)) {
        char iface[IFNAMSIZ];
        int link, level, noise_val;
        
        if (sscanf(line, "%s %*d %d. %d. %d.", iface, &link, &level, &noise_val) == 4) {
            // Remove colon from interface name
            char *colon = strchr(iface, ':');
            if (colon) *colon = '\0';
            
            if (strcmp(iface, interface) == 0) {
                *quality = link;
                *signal = level;
                *noise = noise_val;
                fclose(fp);
                return 0;
            }
        }
    }
    
    fclose(fp);
    return -1;
}
#endif

#ifdef PLATFORM_MACOS
int iokit_get_interface_info(const char *interface, enhanced_interface_t *info) {
    // macOS implementation using IOKit
    // This would require linking with IOKit framework
    
    // Get interface info using system calls
    char command[256];
    FILE *fp;
    
    // Get driver info
    snprintf(command, sizeof(command), "kextstat | grep -i wireless");
    fp = popen(command, "r");
    if (fp) {
        char line[256];
        if (fgets(line, sizeof(line), fp)) {
            // Parse driver info from kextstat output
            sscanf(line, "%*s %*s %*s %*s %*s %63s", info->driver);
        }
        pclose(fp);
    }
    
    // Get interface details using airport utility
    snprintf(command, sizeof(command), "%s -I", AIRPORT_PATH);
    fp = popen(command, "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, "BSSID:")) {
                sscanf(line, " BSSID: %17s", info->mac_address);
            } else if (strstr(line, "RSSI:")) {
                sscanf(line, " RSSI: %d", &info->signal_level);
            }
        }
        pclose(fp);
    }
    
    info->last_update = time(NULL);
    return 0;
}

int airport_set_channel(const char *interface, int channel) {
    char command[256];
    snprintf(command, sizeof(command), "%s --channel=%d", AIRPORT_PATH, channel);
    return system(command);
}
#endif

int get_gps_coordinates(gps_coords_t *coords) {
    memset(coords, 0, sizeof(gps_coords_t));
    
    // Try to get GPS from gpsd if available
    FILE *fp = popen("gpspipe -w -n 1 2>/dev/null", "r");
    if (fp) {
        char line[512];
        if (fgets(line, sizeof(line), fp)) {
            // Parse JSON output from gpsd
            char *lat_str = strstr(line, "\"lat\":");
            char *lon_str = strstr(line, "\"lon\":");
            char *alt_str = strstr(line, "\"alt\":");
            
            if (lat_str && lon_str) {
                coords->latitude = strtod(lat_str + 6, NULL);
                coords->longitude = strtod(lon_str + 6, NULL);
                if (alt_str) {
                    coords->altitude = strtod(alt_str + 6, NULL);
                }
                coords->timestamp = time(NULL);
                coords->valid = 1;
            }
        }
        pclose(fp);
    }
    
    return coords->valid ? 0 : -1;
}
