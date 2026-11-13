"""PCAP packet analysis and anomaly detection using Scapy for SentinelAI."""

from __future__ import annotations

import os
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.dns import DNS, DNSQR
    from scapy.utils import rdpcap
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

# Suspicious TLDs often seen in free/disposable phishing infrastructure
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".buzz", ".work"}

# Ports commonly associated with malware beacons, backdoors, or unencrypted cleartext
HIGH_RISK_PORTS = {
    4444: "Metasploit default listener",
    6667: "IRC cleartext (often C2 beacon)",
    1337: "Common hacker backdoor port",
    31337: "Back Orifice Trojan default",
    23: "Telnet cleartext management",
}


class PacketAnalyzer:
    """Extracts metadata and flags network-level anomalies from PCAP captures."""

    def __init__(self):
        pass

    def analyze_pcap(self, pcap_path: str) -> Dict[str, Any]:
        """Analyze a PCAP file and return aggregated connection statistics and anomalies."""
        if not os.path.exists(pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

        if not HAS_SCAPY:
            return {
                "error": "Scapy is not installed in the active environment.",
                "total_packets": 0,
                "protocols": {},
                "dns_queries": [],
                "anomalies": [],
            }

        try:
            packets = rdpcap(pcap_path)
        except Exception as e:
            return {
                "error": f"Failed to read PCAP: {e}",
                "total_packets": 0,
                "protocols": {},
                "dns_queries": [],
                "anomalies": [],
            }

        total_packets = len(packets)
        protocol_counts: Counter = Counter()
        src_ips: Counter = Counter()
        dst_ips: Counter = Counter()
        dns_queries: List[Dict[str, Any]] = []
        anomalies: List[Dict[str, Any]] = []

        for pkt in packets:
            # 1. Protocol Identification
            if IP in pkt:
                ip_layer = pkt[IP]
                src = ip_layer.src
                dst = ip_layer.dst
                src_ips[src] += 1
                dst_ips[dst] += 1

                proto_name = "IP"
                if TCP in pkt:
                    proto_name = "TCP"
                    sport = pkt[TCP].sport
                    dport = pkt[TCP].dport

                    if dport in HIGH_RISK_PORTS:
                        anomalies.append({
                            "type": "suspicious_port",
                            "severity": "high",
                            "description": f"Connection directed to known high-risk port {dport} ({HIGH_RISK_PORTS[dport]})",
                            "evidence": f"{src}:{sport} -> {dst}:{dport}",
                        })
                elif UDP in pkt:
                    proto_name = "UDP"
                    dport = pkt[UDP].dport
                    if dport in HIGH_RISK_PORTS:
                        anomalies.append({
                            "type": "suspicious_port",
                            "severity": "high",
                            "description": f"UDP traffic to unusual port {dport}",
                            "evidence": f"{src} -> {dst}:{dport}",
                        })

                protocol_counts[proto_name] += 1

            # 2. DNS Query Analysis
            if DNS in pkt and pkt.haslayer(DNSQR):
                try:
                    qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                    dns_queries.append({
                        "query": qname,
                        "time": float(pkt.time),
                    })
                    protocol_counts["DNS"] += 1

                    # Check for suspicious TLD
                    for tld in SUSPICIOUS_TLDS:
                        if qname.endswith(tld):
                            anomalies.append({
                                "type": "suspicious_dns_tld",
                                "severity": "medium",
                                "description": f"DNS resolution query for high-risk TLD domain '{qname}'",
                                "evidence": qname,
                            })
                            break

                    # Check for potential DNS exfiltration / tunneling (excessive query length)
                    if len(qname) > 65:
                        anomalies.append({
                            "type": "dns_tunneling_indicator",
                            "severity": "high",
                            "description": f"Unusually long DNS label/name ({len(qname)} chars), potential DNS exfiltration tunnel",
                            "evidence": qname,
                        })
                except Exception:
                    pass

        # Check for potential port scan / excessive connection fan-out
        if len(dst_ips) > 50:
            anomalies.append({
                "type": "port_scan_or_sweep",
                "severity": "high",
                "description": f"Large number of distinct destination IPs contacted ({len(dst_ips)} targets)",
                "evidence": f"Total destinations: {len(dst_ips)}",
            })

        return {
            "total_packets": total_packets,
            "protocols": dict(protocol_counts),
            "top_sources": src_ips.most_common(5),
            "top_destinations": dst_ips.most_common(5),
            "dns_queries": dns_queries[:50],
            "anomalies": anomalies,
            "scanned_at": datetime.utcnow().isoformat(),
        }
