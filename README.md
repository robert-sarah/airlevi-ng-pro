# AirLevi-ng - WiFi Security Testing Suite

AirLevi-ng is a complete WiFi security testing suite similar to aircrack-ng, written in C/C++ with real functionality for wireless network analysis and security testing.

## Components

- **airmon-levi**: Monitor mode management
- **airodump-levi**: Packet capture and analysis
- **aireplay-levi**: Injection attacks and deauthentication
- **aircrack-levi**: WEP/WPA/WPA2 password cracking
- **airdecap-levi**: Packet decryption
- **packetforge-levi**: Custom packet creation

## Building

```bash
make all
```

## Usage

### Monitor Mode
```bash
sudo ./airmon-levi start wlan0
```

### Packet Capture
```bash
sudo ./airodump-levi wlan0mon
```

### Deauth Attack
```bash
sudo ./aireplay-levi --deauth 10 -a [BSSID] wlan0mon
```

### Cracking
```bash
./aircrack-levi -w wordlist.txt capture.cap
```

## Requirements

- Linux/Unix system
- Root privileges for monitor mode
- Compatible wireless adapter
- libpcap development libraries

## Legal Notice

This software is for educational and authorized testing purposes only. Users are responsible for complying with applicable laws and regulations.
