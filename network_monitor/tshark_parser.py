"""Tshark CLI subprocess integration for Wireshark-compatible packet extraction."""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any, Dict, List


def is_tshark_available() -> bool:
    """Return True if the tshark command is found in system PATH."""
    return shutil.which("tshark") is not None


def parse_pcap_with_tshark(pcap_path: str, max_packets: int = 200) -> Dict[str, Any]:
    """Parse PCAP file using the tshark command-line utility.

    Returns:
        Dict with records, status, and summary counts.
    """
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    if not is_tshark_available():
        return {
            "status": "tshark_unavailable",
            "message": "tshark utility not found. Install Wireshark/tshark on Linux via: sudo apt install tshark",
            "records": [],
        }

    cmd = [
        "tshark",
        "-r", pcap_path,
        "-c", str(max_packets),
        "-T", "fields",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "dns.qry.name",
        "-e", "_ws.col.Protocol",
    ]

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "message": "tshark execution timed out after 20 seconds",
            "records": [],
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "records": [],
        }

    records: List[Dict[str, Any]] = []
    lines = proc.stdout.strip().splitlines()

    for line in lines:
        parts = line.split("\t")
        if len(parts) >= 9:
            time_val, src_ip, dst_ip, tcp_sport, tcp_dport, udp_sport, udp_dport, dns_name, proto = parts[:9]
            sport = tcp_sport or udp_sport or ""
            dport = tcp_dport or udp_dport or ""
            records.append({
                "time": time_val.strip(),
                "src_ip": src_ip.strip(),
                "dst_ip": dst_ip.strip(),
                "src_port": sport.strip(),
                "dst_port": dport.strip(),
                "dns_query": dns_name.strip(),
                "protocol": proto.strip(),
            })

    return {
        "status": "success",
        "total_parsed": len(records),
        "records": records,
    }
