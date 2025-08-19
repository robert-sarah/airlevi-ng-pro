___    _      __           _                    
   /   |  (_)____/ /   ___   _(_)                   
  / /| | / / ___/ /   / _ \ | / /                    
 / ___ |/ / /  / /___/  __/ |/ /                     
/_/  |_/_/_/  /_____/\___/|___/                      

# AirLevi-ng v1.0.0 - Complete WiFi Security Suite

**Professional WiFi Penetration Testing & IoT Security Framework**

AirLevi-ng is a comprehensive next-generation WiFi security testing suite with advanced features including WPA3 support, IoT device scanning, automated penetration testing, cloud integration, mobile companion apps, and enterprise-grade security auditing capabilities.

## Core Tools

- **airmon-levi** - Advanced monitor mode management with chipset detection
- **airodump-levi** - Enhanced packet capture with GPS tracking and real-time analysis
- **aireplay-levi** - Sophisticated injection attacks with test capabilities
- **aircrack-levi** - Multi-threaded WEP/WPA/WPA2/WPA3 password cracking
- **airdecap-levi** - Batch packet decryption with multiple format support
- **packetforge-levi** - Advanced custom packet creation and injection

## Advanced Suite

- **airlevi-turbo** - Ultra-fast multi-threaded WiFi scanner with real-time database
- **airlevi-ml** - Machine learning engine for anomaly and attack detection
- **airlevi-crack-engine** - GPU-accelerated password cracking with AVX2 optimization
- **airlevi-wardrive** - Professional wardriving with live mapping and GPS integration

## Enterprise & IoT Security

- **airlevi-enterprise** - RADIUS/802.1X testing and certificate analysis
- **airlevi-bluetooth** - Bluetooth Classic/LE scanner with vulnerability assessment
- **airlevi-iot** - Multi-protocol IoT device scanner (Zigbee, Z-Wave, LoRa, Thread)
- **airlevi-forensics** - Advanced packet analysis and digital forensics

## Automation & Integration

- **airlevi-automation** - Automated penetration testing workflows with scheduling
- **airlevi-web** - Real-time web dashboard with monitoring interface
- **airlevi-api** - REST API server for remote control and integration
- **airlevi-mobile** - Mobile companion app backend with push notifications
- **airlevi-cloud** - Cloud sync, reporting, and advanced analytics
- **airlevi-test** - Comprehensive test suite with CI/CD integration

## Build Requirements

### Core Dependencies
- GCC compiler with C99 support
- libpcap development headers
- OpenSSL development headers
- pthread library
- SQLite3 development headers
- JSON-C library
- GPS daemon (gpsd)
- Math library (libm)

### Advanced Dependencies
- libmicrohttpd (web interface)
- libcurl (cloud integration)
- BlueZ libraries (Bluetooth scanning)
- libqrencode (mobile pairing)
- FreeRADIUS client library (enterprise)
- Zigbee/Z-Wave libraries (IoT scanning)
- libpcre (pattern matching)
- zlib (compression)
- libcheck (testing framework)

### Ubuntu/Debian:
```bash
sudo apt-get update
sudo apt-get install build-essential libpcap-dev libssl-dev \
                     libsqlite3-dev libjson-c-dev gpsd libgps-dev \
                     libmicrohttpd-dev libcurl4-openssl-dev \
                     libbluetooth-dev libqrencode-dev \
                     libfreeradius-client-dev libpcre3-dev \
                     zlib1g-dev check pkg-config
```

### CentOS/RHEL/Fedora:
```bash
sudo yum install gcc libpcap-devel openssl-devel sqlite-devel \
                 json-c-devel gpsd-devel libmicrohttpd-devel \
                 libcurl-devel bluez-libs-devel qrencode-devel \
                 freeradius-client-devel pcre-devel zlib-devel check-devel
```

### macOS:
```bash
brew install libpcap openssl sqlite json-c gpsd libmicrohttpd \
             curl qrencode pcre zlib check
```

## Quick Start

### 1. Install Dependencies
```bash
# Run automated dependency installer
sudo ./scripts/install-deps.sh
```

### 2. Build AirLevi-ng
```bash
# Build with optimization
./scripts/build.sh

# Or manual build
make clean && make -j$(nproc)
```

### 3. Basic WiFi Scan
```bash
# Enable monitor mode
sudo ./airmon-levi start wlan0

# Scan for networks
sudo ./airodump-levi wlan0mon

# Advanced turbo scan
sudo ./airlevi-turbo --interface wlan0mon --gps --ml-detect
```

### 4. Web Interface
```bash
# Start web dashboard
sudo ./airlevi-web --port 8080 --interface wlan0mon
# Access: http://localhost:8080
```

### 5. IoT Device Scanning
```bash
# Scan all IoT protocols
sudo ./airlevi-iot --scan-all --vulnerability-scan

# Bluetooth scanning
sudo ./airlevi-bluetooth --scan-classic --scan-le --continuous
```

## System Requirements

### Minimum Requirements
- Linux/Unix system (Ubuntu 18.04+, macOS 10.15+)
- Root privileges for monitor mode and raw sockets
- Compatible wireless adapter with monitor mode support
- 2GB RAM, 1GB disk space
- Internet connection for cloud features

### Recommended Hardware
- Multi-core CPU (4+ cores) for optimal performance
- 8GB+ RAM for large-scale scanning
- SSD storage for database operations
- USB 3.0 for external wireless adapters
- Bluetooth 4.0+ adapter for IoT scanning
- GPS receiver for wardriving (optional)

### Supported Wireless Adapters
- Atheros AR9271 (recommended)
- Ralink RT3070/RT5370/RT5572
- Realtek RTL8812AU/RTL8814AU
- Intel WiFi 6 AX200/AX201
- Broadcom BCM43xx series

## Advanced Features

### WiFi Security
- **WPA3 SAE Support** - Advanced WPA3 handshake parsing and cracking
- **GPU Acceleration** - CUDA/OpenCL support for password cracking
- **AVX2 Optimization** - Vectorized cryptographic operations
- **ML Anomaly Detection** - AI-powered attack and intrusion detection
- **Real-time GPS** - Professional wardriving with coordinate logging

### Enterprise Security
- **RADIUS Testing** - 802.1X authentication analysis
- **Certificate Analysis** - X.509 certificate validation and security assessment
- **EAP Method Testing** - Support for EAP-TLS, EAP-PEAP, EAP-TTLS
- **Active Directory Integration** - Enterprise network security auditing

### IoT & Bluetooth Security
- **Multi-Protocol IoT** - Zigbee, Z-Wave, LoRa, Thread/Matter scanning
- **Bluetooth Security** - Classic and LE vulnerability assessment
- **Device Fingerprinting** - Manufacturer and capability detection
- **Vulnerability Database** - Known CVE checks and security scoring

### Automation & Integration
- **Workflow Automation** - Scheduled penetration testing workflows
- **REST API** - Full remote control and integration capabilities
- **Web Dashboard** - Real-time monitoring with WebSocket updates
- **Mobile Companion** - iOS/Android app with push notifications
- **Cloud Sync** - Encrypted data synchronization and reporting

### Forensics & Analysis
- **Deep Packet Inspection** - Advanced traffic analysis and pattern detection
- **Timeline Generation** - Forensic timeline reconstruction
- **Evidence Chain** - Cryptographic integrity verification
- **Multi-format Export** - KML, CSV, JSON, XML, JUnit output support

## Usage Examples

### Automated Penetration Testing
```bash
# Create automated workflow
sudo ./airlevi-automation --create-workflow \
    --name "Daily Security Audit" \
    --schedule "0 2 * * *" \
    --interface wlan0 \
    --attacks 31 # All attack types

# Run in daemon mode
sudo ./airlevi-automation --daemon
```

### Enterprise Security Testing
```bash
# RADIUS server testing
sudo ./airlevi-enterprise --test-radius \
    --server 192.168.1.10 \
    --shared-secret testing123

# Certificate analysis
sudo ./airlevi-enterprise --analyze-certificates \
    --target-network "Corporate-WiFi"
```

### Mobile Integration
```bash
# Start mobile backend
sudo ./airlevi-mobile --port 8082 --generate-qr --push-notifications

# Pair mobile device by scanning QR code
# Control AirLevi remotely via mobile app
```

### Cloud Reporting
```bash
# Generate comprehensive report
sudo ./airlevi-cloud --generate-report \
    --report-type audit \
    --title "Network Security Assessment" \
    --input-db /tmp/airlevi.db

# Sync to cloud
sudo ./airlevi-cloud --sync --api-key YOUR_API_KEY --encrypt
```

## Platform Support

- **Linux** (Ubuntu, Debian, CentOS, Arch, Kali Linux)
- **macOS** (Intel and Apple Silicon)
- **Windows** (WSL2 with full functionality)
- **Docker** (Containerized deployment available)

## Testing & Quality Assurance

```bash
# Run comprehensive test suite
sudo ./airlevi-test --all-tests --output-junit results.xml

# Performance benchmarks
sudo ./airlevi-test --performance-tests --benchmark

# Security validation
sudo ./airlevi-test --security-tests --verbose
```

## API Documentation

### REST API Endpoints
- `GET /api/status` - Server status and statistics
- `GET /api/networks` - Discovered networks
- `POST /api/scan` - Start network scan
- `POST /api/attack` - Launch attack
- `GET /api/results` - Get scan results

### Mobile API
- `POST /mobile/pair` - Pair mobile device
- `GET /mobile/status` - Get scan status
- `POST /mobile/scan` - Remote scan control
- `GET /mobile/alerts` - Security alerts

## Contributing

We welcome contributions! Please read our contributing guidelines and submit pull requests.

### Development Setup
```bash
git clone https://github.com/airlevi-ng/airlevi-ng.git
cd airlevi-ng
./scripts/install-deps.sh
make clean && make debug
./airlevi-test --unit-tests
```

## License

GPL v3.0 - See LICENSE file for details

## Legal Notice

**AirLevi-ng is designed for authorized security testing and educational purposes only.**

- Only use on networks you own or have explicit permission to test
- Comply with all applicable local, state, and federal laws
- Respect privacy and do not intercept communications without authorization
- Use responsibly and ethically in accordance with professional standards

The developers assume no liability for misuse of this software.

## Architecture

```
AirLevi-ng Suite Architecture:

┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Core Tools    │    │  Advanced Suite │    │ Enterprise/IoT  │
├─────────────────┤    ├─────────────────┤    ├─────────────────┤
│ airmon-levi     │    │ airlevi-turbo   │    │ airlevi-enterprise│
│ airodump-levi   │    │ airlevi-ml      │    │ airlevi-bluetooth │
│ aireplay-levi   │    │ airlevi-crack   │    │ airlevi-iot       │
│ aircrack-levi   │    │ airlevi-wardrive│    │ airlevi-forensics │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         └───────────────────────┼───────────────────────┘
                                 │
┌─────────────────────────────────┼─────────────────────────────────┐
│              Integration Layer                                    │
├─────────────────┬─────────────────┬─────────────────┬─────────────┤
│ airlevi-web     │ airlevi-api     │ airlevi-mobile  │ airlevi-cloud│
│ (Dashboard)     │ (REST API)      │ (Mobile Backend)│ (Cloud Sync) │
└─────────────────┴─────────────────┴─────────────────┴─────────────┘
         │                       │                       │
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Web Browser   │    │   Mobile Apps   │    │  Cloud Services │
│   Dashboard     │    │  iOS/Android    │    │   & Reporting   │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

## Performance Benchmarks

- **Packet Processing**: 50,000+ packets/second
- **Network Scanning**: 2.4/5GHz simultaneous scanning
- **Password Cracking**: GPU-accelerated (10M+ passwords/second)
- **IoT Discovery**: Multi-protocol concurrent scanning
- **Memory Usage**: <100MB base footprint
- **Database**: SQLite with 1M+ network records

## Support

- **Email**: support@airlevi-ng.org
- **Discord**: https://discord.gg/airlevi-ng
- **Issues**: https://github.com/airlevi-ng/airlevi-ng/issues
- **Wiki**: https://github.com/airlevi-ng/airlevi-ng/wiki
- **Documentation**: https://docs.airlevi-ng.org

---

## Changelog

### v1.0.0 (2024-08-19)
- ✅ Complete core WiFi security suite
- ✅ Advanced enterprise security testing
- ✅ IoT device scanning (Zigbee, Z-Wave, LoRa, Thread)
- ✅ Bluetooth Classic/LE security assessment
- ✅ Automated penetration testing workflows
- ✅ Real-time web dashboard with REST API
- ✅ Mobile companion app integration
- ✅ Cloud sync and advanced reporting
- ✅ Comprehensive forensics and packet analysis
- ✅ Full test suite with CI/CD integration
- ✅ Cross-platform support (Linux, macOS, Windows/WSL)

**Made with ❤️ by the AirLevi-ng Team**

*"Empowering security professionals with next-generation WiFi and IoT security testing capabilities."*
