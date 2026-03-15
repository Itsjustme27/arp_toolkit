# ARP Toolkit — Attack & Detection in C

A low-level ARP spoofing and detection toolkit built from scratch in C using raw sockets and libpcap. No external attack libraries. Every packet crafted byte by byte.

Built by [@Itsjustme27](https://github.com/Itsjustme27) | MX Linux | SOC L1 Analyst

---

## What is ARP Spoofing?

ARP (Address Resolution Protocol) maps IP addresses to MAC addresses on a local network. It has zero authentication — anyone can send an ARP reply claiming to be any IP.

```
Normal ARP:
Host A:  "who has 192.168.1.1?"
Router:  "I do — MAC: aa:bb:cc:dd:ee:ff"
Host A:  caches it, sends traffic normally ✅

ARP Spoofing:
Host A:   "who has 192.168.1.1?"
Attacker: "I do 😈 — MAC: 11:22:33:44:55:66"
Host A:   caches attacker MAC
          all traffic → attacker (MITM) 🚨
```

---

## Tools

### 1. arp_monitor
Passively captures ARP traffic and detects spoofing attempts by tracking MAC address changes per IP.

**Detects:**
- Unsolicited ARP replies
- MAC address changes for known IPs
- High frequency ARP replies (flooding)

### 2. arp_spoof
Sends crafted ARP reply packets at Layer 2 using raw sockets. Poisons a target's ARP cache by claiming to be another IP.

---

## Requirements

```bash
# libpcap for monitor
sudo apt install libpcap-dev

# root access required for both tools
```

---

## Build

```bash
# clone
git clone https://github.com/Itsjustme27/arp-toolkit
cd arp-toolkit

# build monitor
cd arp_monitor
gcc -o arp_monitor main.c -lpcap

# build spoofer
cd ../arp_spoof
gcc -o arp_spoof main.c
```

---

## Usage

### ARP Monitor
```bash
sudo ./arp_monitor
```

### ARP Spoofer
```bash
sudo ./arp_spoof <interface> <target_ip> <spoof_ip>

# example: tell 192.168.1.50 that you are the gateway
sudo ./arp_spoof wlan0 192.168.1.50 192.168.1.1
```

---

## Example Output

### Monitor (normal traffic)
```
ARP Monitor started...
[REQUEST] b4:d5:bd:c4:60:1c (192.168.125.56) -> who has 192.168.125.54?
[REPLY]   98:43:fa:94:17:c7 (192.168.125.54) -> I am 192.168.125.56
```

### Monitor (attack detected) 🚨
```
[REPLY] b4:d5:bd:c4:60:1c (192.168.125.54) -> I am 192.168.125.56

[ALERT] POSSIBLE ARP SPOOF!
   IP     : 192.168.125.54
   OLD MAC : 98:43:fa:94:17:c7
   NEW MAC : b4:d5:bd:c4:60:1c
   ACTION  : investigate!
```

### Spoofer
```
🔴 ARP Spoofing started
   Target  : 192.168.125.56
   Spoofing: 192.168.125.54
   As MAC  : b4:d5:bd:c4:60:1c
   [+] ARP reply sent
   [+] ARP reply sent
```

---

## How Detection Works

```
1. Capture all ARP replies passively
2. Build in-memory ARP cache: { IP → MAC }
3. On every new reply:
   ├── IP not seen before → add to cache
   └── IP seen before    → compare MACs
       ├── MAC same    → legitimate ✅
       └── MAC changed → 🚨 ALERT
4. Alert shows old MAC vs new MAC
```

---

## How to Test It Against Yourself

```bash
# Terminal 1 — flush OS ARP cache
sudo ip neigh flush all

# Terminal 2 — start monitor
sudo ./arp_monitor

# Terminal 3 — ping target to cache real MAC
ping -c 3 <target_ip>

# Terminal 4 — start spoofer
sudo ./arp_spoof wlan0 <target_ip> <spoof_ip>

# Watch Terminal 2 for the alert 🚨
```

---

## Packet Structure

### Ethernet Header (14 bytes)
```
[dst MAC: 6][src MAC: 6][ethertype: 2]
ethertype = 0x0806 (ARP)
```

### ARP Header (28 bytes)
```
[hw_type: 2][proto_type: 2][hw_size: 1][proto_size: 1][opcode: 2]
[sender MAC: 6][sender IP: 4]
[target MAC: 6][target IP: 4]

opcode 1 = REQUEST
opcode 2 = REPLY (spoofed = malicious reply)
```

---

## SOC Relevance

Understanding ARP spoofing at packet level helps SOC analysts:

- Recognize ARP flood patterns in firewall logs
- Understand MITM attack prerequisites
- Write detection rules for gratuitous ARP
- Correlate MAC changes with suspicious activity
- Hunt for ARP poisoning in network logs

**Hunt for in enterprise environments:**
```
├── Same IP, different MAC over time
├── Unsolicited ARP replies (no request)
├── High frequency ARP from single source
└── MAC of gateway or DNS server changing
```

**MITRE ATT&CK:** T1557.002 — Adversary-in-the-Middle: ARP Cache Poisoning

---

## Validated With

Built and validated with Wireshark running side by side — every packet verified at the byte level before committing.

---

## ⚠️ Disclaimer

This toolkit is for **educational purposes** and **authorized security testing only.**

Only run on:
- Your own network
- Lab environments  
- Networks you have explicit permission to test

Unauthorized ARP spoofing is illegal and unethical.

---

## Author

**Prayush Hada** — SOC Analyst @ CryptoGen Nepal  
[GitHub](https://github.com/Itsjustme27) | [Blog](https://hashnode.com/@itsjustme27)

