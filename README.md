___    _      __           _                    
   /   |  (_)____/ /   ___   _(_)                   
  / /| | / / ___/ /   / _ \ | / /                    
 / ___ |/ / /  / /___/  __/ |/ /                     
/_/  |_/_/_/  /_____/\___/|___/                      

# AirLevi-ng v1.0.0 - Advanced WiFi Security Suite

**Professional WiFi Penetration Testing Framework**

AirLevi-ng is a next-generation WiFi security testing suite with advanced features including WPA3 support, GPS wardriving, machine learning anomaly detection, and multi-threaded cracking engines.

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
- **airlevi-wardrive** - Professional wardriving with live mapping and GPS integration creation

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

### Ubuntu/Debian:
```bash
sudo apt-get update
sudo apt-get install build-essential libpcap-dev libssl-dev \
                     libsqlite3-dev libjson-c-dev gpsd libgps-dev \
                     libmath-dev pkg-config
```

### CentOS/RHEL/Fedora:
```bash
sudo yum install gcc libpcap-devel openssl-devel sqlite-devel \
                 json-c-devel gpsd-devel libmath-devel
```

### macOS:
```bash
brew install libpcap openssl sqlite json-c gpsd
```

### Deauth Attack
```bash
sudo ./aireplay-levi --deauth 10 -a [BSSID] wlan0mon
```

## Requirements

- Linux/Unix system
- Root privileges for monitor mode
- Compatible wireless adapter
- libpcap development libraries

## Security Features

- **WPA3 SAE Support** - Advanced WPA3 handshake parsing and cracking
- **GPU Acceleration** - CUDA/OpenCL support for password cracking
- **AVX2 Optimization** - Vectorized cryptographic operations
- **Real-time GPS** - Professional wardriving with coordinate logging
- **ML Anomaly Detection** - AI-powered attack and intrusion detection
- **Multi-format Export** - KML, CSV, JSON, XML output support
- **Live Web Interface** - Real-time monitoring and control
- **Database Integration** - SQLite for persistent network storage

## Platform Support

- **Linux** (Ubuntu, Debian, CentOS, Arch, Kali)
- **macOS** (Intel and Apple Silicon)
- **Windows** (WSL2 support planned)

## Contributing

We welcome contributions! Please read our contributing guidelines and submit pull requests.

## License

GPL v3.0 - See LICENSE file for details

## Legal Notice

**AirLevi-ng is designed for authorized security testing and educational purposes only.**

- Only use on networks you own or have explicit permission to test
- Comply with all applicable local, state, and federal laws
- Respect privacy and do not intercept communications without authorization
- Use responsibly and ethically in accordance with professional standards

The developers assume no liability for misuse of this software.

## Support

- Email: support@airlevi-ng.org
- Discord: https://discord.gg/airlevi-ng
- Issues: https://github.com/airlevi-ng/airlevi-ng/issues
- Wiki: https://github.com/airlevi-ng/airlevi-ng/wiki

---

**Made with by the AirLevi-ng Team**
