#!/bin/bash

# AirLevi-ng Build Script
# Automated build with dependency checking and optimization

set -e

print_banner() {
    echo "    ___    _      __           _                    "
    echo "   /   |  (_)____/ /   ___   _(_)                   "
    echo "  / /| | / / ___/ /   / _ \\ | / /                    "
    echo " / ___ |/ / /  / /___/  __/ |/ /                     "
    echo "/_/  |_/_/_/  /_____/\\___/|___/                      "
    echo ""
    echo "AirLevi-ng v1.0.0 - Build System"
    echo "================================="
    echo ""
}

check_dependencies() {
    echo "[*] Checking build dependencies..."
    
    MISSING_DEPS=()
    
    if ! command -v gcc &> /dev/null; then
        MISSING_DEPS+=("gcc")
    fi
    
    if ! command -v make &> /dev/null; then
        MISSING_DEPS+=("make")
    fi
    
    if ! pkg-config --exists libpcap; then
        MISSING_DEPS+=("libpcap-dev")
    fi
    
    if ! pkg-config --exists openssl; then
        MISSING_DEPS+=("openssl-dev")
    fi
    
    if ! pkg-config --exists sqlite3; then
        MISSING_DEPS+=("sqlite3-dev")
    fi
    
    if [[ ${#MISSING_DEPS[@]} -gt 0 ]]; then
        echo "[-] Missing dependencies: ${MISSING_DEPS[*]}"
        echo "[*] Run ./scripts/install-deps.sh to install them"
        exit 1
    fi
    
    echo "[+] All dependencies satisfied"
}

optimize_build() {
    echo "[*] Detecting CPU features for optimization..."
    
    EXTRA_CFLAGS=""
    
    if grep -q "avx2" /proc/cpuinfo 2>/dev/null; then
        EXTRA_CFLAGS="$EXTRA_CFLAGS -mavx2"
        echo "[+] AVX2 support detected"
    fi
    
    if grep -q "sse4_2" /proc/cpuinfo 2>/dev/null; then
        EXTRA_CFLAGS="$EXTRA_CFLAGS -msse4.2"
        echo "[+] SSE4.2 support detected"
    fi
    
    CPU_CORES=$(nproc 2>/dev/null || echo "4")
    echo "[+] Building with $CPU_CORES parallel jobs"
    
    export EXTRA_CFLAGS
    export CPU_CORES
}

build_project() {
    echo "[*] Building AirLevi-ng suite..."
    
    # Clean previous build
    make clean 2>/dev/null || true
    
    # Build with optimizations
    if [[ -n "$EXTRA_CFLAGS" ]]; then
        make -j$CPU_CORES CFLAGS="$CFLAGS $EXTRA_CFLAGS"
    else
        make -j$CPU_CORES
    fi
    
    echo "[+] Build completed successfully!"
}

verify_build() {
    echo "[*] Verifying build artifacts..."
    
    TOOLS=(
        "bin/airmon-levi"
        "bin/airodump-levi"
        "bin/aireplay-levi"
        "bin/aircrack-levi"
        "bin/airdecap-levi"
        "bin/packetforge-levi"
        "bin/airlevi-turbo"
        "bin/airlevi-ml"
        "bin/airlevi-crack-engine"
        "bin/airlevi-wardrive"
    )
    
    MISSING_TOOLS=()
    
    for tool in "${TOOLS[@]}"; do
        if [[ ! -x "$tool" ]]; then
            MISSING_TOOLS+=("$tool")
        fi
    done
    
    if [[ ${#MISSING_TOOLS[@]} -gt 0 ]]; then
        echo "[-] Missing build artifacts: ${MISSING_TOOLS[*]}"
        exit 1
    fi
    
    echo "[+] All tools built successfully"
    
    # Show file sizes
    echo ""
    echo "[*] Build artifacts:"
    for tool in "${TOOLS[@]}"; do
        size=$(du -h "$tool" | cut -f1)
        echo "    $(basename $tool): $size"
    done
}

run_tests() {
    echo ""
    echo "[*] Running basic functionality tests..."
    
    # Test help output for each tool
    for tool in bin/*-levi bin/airlevi-*; do
        if [[ -x "$tool" ]]; then
            echo -n "    Testing $(basename $tool)... "
            if timeout 5s "$tool" --help >/dev/null 2>&1 || timeout 5s "$tool" -h >/dev/null 2>&1; then
                echo "OK"
            else
                echo "FAILED"
            fi
        fi
    done
    
    echo "[+] Basic tests completed"
}

show_usage() {
    echo "Usage: $0 [options]"
    echo ""
    echo "Options:"
    echo "  --no-optimize    Disable CPU-specific optimizations"
    echo "  --no-test        Skip functionality tests"
    echo "  --debug          Build with debug symbols"
    echo "  --install        Install after successful build"
    echo "  --help           Show this help"
}

main() {
    local no_optimize=false
    local no_test=false
    local debug_build=false
    local install_after=false
    
    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --no-optimize)
                no_optimize=true
                shift
                ;;
            --no-test)
                no_test=true
                shift
                ;;
            --debug)
                debug_build=true
                export CFLAGS="$CFLAGS -g -O0"
                shift
                ;;
            --install)
                install_after=true
                shift
                ;;
            --help)
                show_usage
                exit 0
                ;;
            *)
                echo "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done
    
    print_banner
    check_dependencies
    
    if [[ "$no_optimize" != true ]]; then
        optimize_build
    fi
    
    if [[ "$debug_build" == true ]]; then
        echo "[*] Building with debug symbols"
    fi
    
    build_project
    verify_build
    
    if [[ "$no_test" != true ]]; then
        run_tests
    fi
    
    echo ""
    echo "[+] AirLevi-ng build completed successfully!"
    echo ""
    echo "Next steps:"
    echo "  - Run 'sudo make install' to install system-wide"
    echo "  - Or use tools directly from bin/ directory"
    echo "  - Check README.md for usage examples"
    
    if [[ "$install_after" == true ]]; then
        echo ""
        echo "[*] Installing AirLevi-ng suite..."
        sudo make install
        echo "[+] Installation completed!"
    fi
}

main "$@"
