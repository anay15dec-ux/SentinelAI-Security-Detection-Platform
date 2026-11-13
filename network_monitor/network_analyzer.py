"""High-level Network Analyzer orchestrating packet and tshark parsers."""

from __future__ import annotations

import glob
import os
from typing import Any, Dict, List, Optional

from network_monitor.packet_analyzer import PacketAnalyzer
from network_monitor.tshark_parser import parse_pcap_with_tshark

DEFAULT_PCAP_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "logs",
)


class NetworkAnalyzer:
    """Unified network traffic analysis and anomaly reporting service."""

    def __init__(self, pcap_dir: Optional[str] = None):
        self.pcap_dir = pcap_dir or DEFAULT_PCAP_DIR
        self.packet_analyzer = PacketAnalyzer()

    def find_latest_pcap(self) -> Optional[str]:
        """Locate the most recent .pcap file in the configured logs directory."""
        if not os.path.exists(self.pcap_dir):
            return None
        pcaps = glob.glob(os.path.join(self.pcap_dir, "*.pcap"))
        if not pcaps:
            return None
        # Sort by modification time descending
        pcaps.sort(key=os.path.getmtime, reverse=True)
        return pcaps[0]

    def analyze(self, pcap_path: Optional[str] = None) -> Dict[str, Any]:
        """Perform comprehensive network audit on the designated or latest PCAP."""
        target_pcap = pcap_path or self.find_latest_pcap()

        if not target_pcap or not os.path.exists(target_pcap):
            return {
                "status": "no_pcap_available",
                "message": f"No PCAP files found in directory: {self.pcap_dir}",
                "total_packets": 0,
                "protocols": {},
                "dns_queries": [],
                "anomalies": [],
            }

        # 1. Scapy-based deep feature inspection
        analysis = self.packet_analyzer.analyze_pcap(target_pcap)
        analysis["pcap_file"] = os.path.basename(target_pcap)
        analysis["status"] = "analyzed"

        # 2. Add tshark detail if available
        tshark_info = parse_pcap_with_tshark(target_pcap, max_packets=50)
        analysis["tshark_status"] = tshark_info.get("status")

        return analysis

    def get_dns_analysis(self, pcap_path: Optional[str] = None) -> Dict[str, Any]:
        """Extract and report DNS queries and potential DNS anomalies."""
        data = self.analyze(pcap_path)
        queries = data.get("dns_queries", [])
        dns_anomalies = [a for a in data.get("anomalies", []) if "dns" in a.get("type", "")]

        unique_domains = list(set(q["query"] for q in queries if "query" in q))

        return {
            "total_queries": len(queries),
            "unique_domains_count": len(unique_domains),
            "unique_domains": unique_domains[:30],
            "anomalies": dns_anomalies,
        }

    def get_connection_stats(self, pcap_path: Optional[str] = None) -> Dict[str, Any]:
        """Return protocol statistics and top talking endpoints."""
        data = self.analyze(pcap_path)
        return {
            "total_packets": data.get("total_packets", 0),
            "protocols": data.get("protocols", {}),
            "top_sources": data.get("top_sources", []),
            "top_destinations": data.get("top_destinations", []),
        }

    def get_anomalies(self, pcap_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return flagged security anomalies."""
        data = self.analyze(pcap_path)
        return data.get("anomalies", [])
