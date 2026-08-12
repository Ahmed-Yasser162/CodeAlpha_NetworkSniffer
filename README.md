# Basic Network Sniffer

Python script that captures and analyzes network traffic in real time. Built for CodeAlpha Cybersecurity Internship - Task 1.

## What it does

Captures live packets from the network and shows:
- Protocol (TCP / UDP / ICMP)
- Source and destination IP + port
- Packet size
- A short preview of the payload if there is one

At the end it prints a summary of how many packets of each type were captured. You can also save everything to a `.pcap` file to open later in Wireshark.

## Requirements

- Python 3.8+
- Scapy library
- Admin/root permissions (needed to capture raw packets)
- Windows only: install Npcap first (https://npcap.com/)

```bash
pip install -r requirements.txt
```

## How to run it

```bash
# Linux / macOS
sudo python3 network_sniffer.py

# Windows (open CMD/PowerShell as Administrator first)
python network_sniffer.py
```

Stop it anytime with Ctrl+C, it'll print a summary before exiting.

### Options

- `-i` choose a specific interface, e.g. `-i eth0`
- `-c` stop after a number of packets, e.g. `-c 100`
- `-f` filter traffic, e.g. `-f tcp` or `-f "port 80"`
- `-o` save capture to a pcap file, e.g. `-o capture.pcap`

Example:
```bash
sudo python3 network_sniffer.py -f tcp -c 50 -o capture.pcap
```

## Sample run

```
Total packets captured : 193
  TCP    : 31
  UDP    : 162
  ICMP   : 0
  OTHER  : 0
```

Most of the traffic here was UDP, mainly DNS lookups running in the background. When I ran it while browsing/streaming, TCP was the majority instead - makes sense since most web traffic (HTTPS) runs over TCP.

## Notes

- Only tested on my own machine/network. This is for learning purposes only, don't run it on networks you don't own or have permission to monitor.
- Built using the `scapy` library for packet capture and parsing.

## Author

Ahmed Yasser Hamdy - Cybersecurity Intern @ CodeAlpha
