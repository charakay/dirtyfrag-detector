#!/usr/bin/env python3
"""
Dirty Frag (CVE Pending) — Precondition Detector
Safe, non-destructive. Checks if exploit paths are open.
Does NOT attempt exploitation.
"""

import os
import sys
import platform
import subprocess

def log(msg): print(f"[*] {msg}", flush=True)
def ok(msg):  print(f"[+] {msg}", flush=True)
def warn(msg): print(f"[!] {msg}", flush=True)
def fail(msg): print(f"[-] {msg}", flush=True)

def check_kernel():
    kernel = platform.release()
    log(f"Kernel: {kernel}")
    log(f"Arch: {platform.machine()}")
    return kernel

def check_module(name):
    try:
        result = subprocess.run(
            ["grep", "-c", f"^{name} ", "/proc/modules"],
            capture_output=True, text=True
        )
        return result.returncode == 0 and int(result.stdout.strip()) > 0
    except Exception:
        return False

def check_modprobe_blacklist(name):
    try:
        result = subprocess.run(
            ["grep", "-r", name, "/etc/modprobe.d/"],
            capture_output=True, text=True
        )
        return result.returncode == 0 and result.stdout.strip() != ""
    except Exception:
        return False

def check_userns():
    """Check if unprivileged user namespaces are available (ESP path requirement)"""
    try:
        with open("/proc/sys/kernel/unprivileged_userns_clone") as f:
            val = f.read().strip()
            return val == "1"
    except FileNotFoundError:
        # kernel param doesn't exist — check max_user_namespaces instead
        try:
            with open("/proc/sys/user/max_user_namespaces") as f:
                val = f.read().strip()
                return int(val) > 0
        except Exception:
            return True  # assume available if we can't check

def check_rxrpc_socket():
    """Try opening an AF_RXRPC socket — if it works, rxrpc module is loadable"""
    try:
        import socket
        AF_RXRPC = 33
        s = socket.socket(AF_RXRPC, socket.SOCK_DGRAM, 2)  # PF_INET=2
        s.close()
        return True
    except OSError:
        return False

def check_esp_socket():
    """Try opening an AF_INET socket with IPPROTO_ESP"""
    try:
        import socket
        IPPROTO_ESP = 50
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, IPPROTO_ESP)
        s.close()
        return True
    except OSError:
        return False

def main():
    print("", flush=True)
    print("=== Dirty Frag Detector ===", flush=True)
    print("=== Safe precondition check — no exploitation attempted ===", flush=True)
    print("", flush=True)

    kernel = check_kernel()
    print("", flush=True)

    # --- RxRPC Path ---
    print("--- RxRPC Path (no namespace required) ---", flush=True)
    rxrpc_loaded = check_module("rxrpc")
    rxrpc_blacklisted = check_modprobe_blacklist("rxrpc")
    rxrpc_socket = check_rxrpc_socket()

    if rxrpc_loaded:
        warn("rxrpc module is currently LOADED")
    else:
        fail("rxrpc module is NOT loaded")

    if rxrpc_blacklisted:
        ok("rxrpc is blacklisted in modprobe.d — mitigation applied")
    else:
        warn("rxrpc is NOT blacklisted in modprobe.d")

    if rxrpc_socket:
        warn("AF_RXRPC socket creation SUCCEEDED — RxRPC path is OPEN")
        rxrpc_vulnerable = True
    else:
        ok("AF_RXRPC socket creation FAILED — RxRPC path is BLOCKED")
        rxrpc_vulnerable = False

    print("", flush=True)

    # --- ESP Path ---
    print("--- ESP/xfrm Path (requires unprivileged namespaces) ---", flush=True)
    userns_available = check_userns()
    esp4_loaded = check_module("esp4")
    esp6_loaded = check_module("esp6")
    esp4_blacklisted = check_modprobe_blacklist("esp4")
    esp6_blacklisted = check_modprobe_blacklist("esp6")

    if userns_available:
        warn("Unprivileged user namespaces are AVAILABLE — ESP path precondition met")
    else:
        ok("Unprivileged user namespaces are BLOCKED — ESP path is blocked")

    if esp4_loaded or esp6_loaded:
        warn(f"esp4={'loaded' if esp4_loaded else 'not loaded'} esp6={'loaded' if esp6_loaded else 'not loaded'}")
    else:
        ok("esp4 and esp6 modules are NOT loaded")

    if esp4_blacklisted and esp6_blacklisted:
        ok("esp4 and esp6 are blacklisted in modprobe.d — mitigation applied")
    else:
        warn("esp4/esp6 NOT fully blacklisted in modprobe.d")

    esp_vulnerable = userns_available and (esp4_loaded or esp6_loaded)

    print("", flush=True)

    # --- Summary ---
    print("=== RESULT ===", flush=True)

    if not rxrpc_vulnerable and not esp_vulnerable:
        ok("Preconditions NOT met for either exploit path")
        ok("NOT vulnerable to Dirty Frag via known paths on this kernel")
    else:
        if rxrpc_vulnerable:
            warn("POTENTIALLY VULNERABLE via RxRPC path")
            warn("rxrpc module is accessible — apply mitigation:")
            warn('  echo "install rxrpc /bin/false" | sudo tee /etc/modprobe.d/disable-rxrpc.conf')
            warn("  sudo rmmod rxrpc 2>/dev/null || true")
        if esp_vulnerable:
            warn("POTENTIALLY VULNERABLE via ESP path")
            warn("Unprivileged namespaces + esp modules available — apply mitigation:")
            warn("  sudo sysctl -w kernel.unprivileged_userns_clone=0")

    print("", flush=True)
    print("Ref: https://thehackernews.com/2026/05/linux-kernel-dirty-frag-lpe-exploit.html", flush=True)
    print("=== Done ===", flush=True)

if __name__ == "__main__":
    main()
