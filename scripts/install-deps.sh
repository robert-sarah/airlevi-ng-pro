#!/bin/bash

# AirLevi-ng Dependency Installation Script
# Automatically detects OS and installs required dependencies

set -e

print_banner() {
    echo "    ___    _      __           _                    "
    echo "   /   |  (_)____/ /   ___   _(_)                   "
    echo "  / /| | / / ___/ /   / _ \\ | / /                    "
    echo " / ___ |/ / /  / /___/  __/ |/ /                     "
    echo "/_/  |_/_/_/  /_____/\\___/|___/                      "
    echo ""
    echo "AirLevi-ng v1.0.0 - Dependency Installer"
    echo "========================================"
    echo ""
}

detect_os() {
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        if command -v apt-get &> /dev/null; then
            OS="ubuntu"
        elif command -v yum &> /dev/null; then
            OS="centos"
        elif command -v dnf &> /dev/null; then
            OS="fedora"
        elif command -v pacman &> /dev/null; then
            OS="arch"
        else
            OS="linux"
        fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        OS="macos"
    else
        OS="unknown"
    fi
}

install_ubuntu_deps() {
    echo "[*] Installing dependencies for Ubuntu/Debian..."
    sudo apt-get update
    sudo apt-get install -y \
        build-essential \
        libpcap-dev \
        libssl-dev \
        libsqlite3-dev \
        libjson-c-dev \
        gpsd \
        libgps-dev \
        pkg-config \
        git \
        make \
        gcc \
        libc6-dev \
        linux-headers-$(uname -r) || true
    
    echo "[+] Ubuntu/Debian dependencies installed successfully!"
}

install_centos_deps() {
    echo "[*] Installing dependencies for CentOS/RHEL..."
    sudo yum groupinstall -y "Development Tools"
    sudo yum install -y \
        libpcap-devel \
        openssl-devel \
        sqlite-devel \
        json-c-devel \
        gpsd-devel \
        kernel-headers \
        kernel-devel \
        git \
        make \
        gcc
    
    echo "[+] CentOS/RHEL dependencies installed successfully!"
}

install_fedora_deps() {
    echo "[*] Installing dependencies for Fedora..."
    sudo dnf groupinstall -y "Development Tools"
    sudo dnf install -y \
        libpcap-devel \
        openssl-devel \
        sqlite-devel \
        json-c-devel \
        gpsd-devel \
        kernel-headers \
        kernel-devel \
        git \
        make \
        gcc
    
    echo "[+] Fedora dependencies installed successfully!"
}

install_arch_deps() {
    echo "[*] Installing dependencies for Arch Linux..."
    sudo pacman -Sy --needed \
        base-devel \
        libpcap \
        openssl \
        sqlite \
        json-c \
        gpsd \
        linux-headers \
        git \
        make \
        gcc
    
    echo "[+] Arch Linux dependencies installed successfully!"
}

install_macos_deps() {
    echo "[*] Installing dependencies for macOS..."
    
    if ! command -v brew &> /dev/null; then
        echo "[!] Homebrew not found. Installing Homebrew..."
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    fi
    
    brew update
    brew install \
        libpcap \
        openssl \
        sqlite \
        json-c \
        gpsd \
        pkg-config \
        git \
        make \
        gcc
    
    echo "[+] macOS dependencies installed successfully!"
}

check_permissions() {
    if [[ $EUID -eq 0 ]]; then
        echo "[!] This script should not be run as root directly."
        echo "[*] It will use sudo when needed for package installation."
        exit 1
    fi
}

verify_installation() {
    echo ""
    echo "[*] Verifying installation..."
    
    MISSING_DEPS=()
    
    # Check for essential libraries
    if ! pkg-config --exists libpcap; then
        MISSING_DEPS+=("libpcap")
    fi
    
    if ! pkg-config --exists openssl; then
        MISSING_DEPS+=("openssl")
    fi
    
    if ! pkg-config --exists sqlite3; then
        MISSING_DEPS+=("sqlite3")
    fi
    
    if [[ ${#MISSING_DEPS[@]} -eq 0 ]]; then
        echo "[+] All essential dependencies verified successfully!"
        return 0
    else
        echo "[-] Missing dependencies: ${MISSING_DEPS[*]}"
        return 1
    fi
}

main() {
    print_banner
    check_permissions
    detect_os
    
    echo "[*] Detected OS: $OS"
    echo ""
    
    case $OS in
        ubuntu)
            install_ubuntu_deps
            ;;
        centos)
            install_centos_deps
            ;;
        fedora)
            install_fedora_deps
            ;;
        arch)
            install_arch_deps
            ;;
        macos)
            install_macos_deps
            ;;
        *)
            echo "[-] Unsupported operating system: $OSTYPE"
            echo "[*] Please install dependencies manually:"
            echo "    - GCC compiler and build tools"
            echo "    - libpcap development headers"
            echo "    - OpenSSL development headers"
            echo "    - SQLite3 development headers"
            echo "    - JSON-C library"
            echo "    - GPS daemon (gpsd)"
            exit 1
            ;;
    esac
    
    verify_installation
    
    echo ""
    echo "[+] Dependencies installation completed!"
    echo "[*] You can now build AirLevi-ng with: make"
    echo "[*] Install with: sudo make install"
}

main "$@"
