#!/usr/bin/env python3
"""
Wi-Fi Intrusion Detection System
Author: Muhindo Kisumba
Requires: Monitor mode enabled
"""

from scapy.all import *
from collections import defaultdict
import logging
import time

# ================= CONFIGURATION =================
INTERFACE = "wlan0mon"     # interface en mode monitor
KNOWN_SSIDS = ["HOME_WIFI"]
DEAUTH_THRESHOLD = 10      # paquets deauth en 10s
TIME_WINDOW = 10
LOG_FILE = "wifi_ids.log"
# =================================================

clients = set()
deauth_counter = defaultdict(list)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

def alert(msg):
    print(f"[ALERT] {msg}")
    logging.warning(msg)

def detect_wifi(pkt):
    # Détection des clients Wi-Fi
    if pkt.haslayer(Dot11):
        if pkt.type == 2:  # Data frame
            mac = pkt.addr2
            if mac and mac not in clients:
                clients.add(mac)
                alert(f"New Wi-Fi client detected: {mac}")

    # Détection des attaques Deauthentication
    if pkt.haslayer(Dot11Deauth):
        src = pkt.addr2
        now = time.time()
        deauth_counter[src].append(now)

        deauth_counter[src] = [
            t for t in deauth_counter[src] if now - t < TIME_WINDOW
        ]

        if len(deauth_counter[src]) >= DEAUTH_THRESHOLD:
            alert(f"Possible Deauthentication attack from {src}")
            deauth_counter[src] = []

    # Détection Rogue Access Point
    if pkt.haslayer(Dot11Beacon):
        ssid = pkt[Dot11Elt].info.decode(errors="ignore")
        bssid = pkt.addr2
        if ssid in KNOWN_SSIDS:
            alert(f"⚠️ Rogue AP detected! SSID={ssid}, BSSID={bssid}")

def start():
    print("=== Wi-Fi IDS Started ===")
    print(f"[*] Monitoring interface: {INTERFACE}")
    sniff(iface=INTERFACE, prn=detect_wifi, store=0)

if __name__ == "__main__":
    start()

