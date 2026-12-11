
from scapy.all import (
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ARP,
    DNS,
    Raw
)


class PacketAnalyzer:
    """
    NetGuard packet inspection and protocol analysis engine.
    """

    def analyze(self, packet):
        """Extract detailed information from a Scapy packet."""

        if packet is None:
            return {"error": "No packet supplied."}

        result = {
            "source": "",
            "destination": "",
            "protocol": "Other",
            "source_port": None,
            "destination_port": None,
            "packet_size": len(packet),
            "ttl": None,
            "tcp_flags": "",
            "tcp_syn": False,
            "tcp_ack": False,
            "tcp_fin": False,
            "tcp_rst": False,
            "dns_query": "",
            "details": [],
            "raw_hex": "",
            "raw_ascii": ""
        }

        # -----------------------------
        # Ethernet information
        # -----------------------------

        if packet.haslayer("Ether"):

            ethernet = packet.getlayer("Ether")

            result["details"].append(
                f"Source MAC: {ethernet.src}"
            )

            result["details"].append(
                f"Destination MAC: {ethernet.dst}"
            )

        # -----------------------------
        # IPv4 information
        # -----------------------------

        if IP in packet:

            ip_layer = packet[IP]

            result["source"] = ip_layer.src
            result["destination"] = ip_layer.dst
            result["protocol"] = "IPv4"
            result["ttl"] = ip_layer.ttl

            result["details"].extend([
                f"IPv4 Source: {ip_layer.src}",
                f"IPv4 Destination: {ip_layer.dst}",
                f"TTL: {ip_layer.ttl}",
                f"IP ID: {ip_layer.id}",
                f"IP Length: {ip_layer.len}"
            ])

        # -----------------------------
        # IPv6 information
        # -----------------------------

        elif IPv6 in packet:

            ip_layer = packet[IPv6]

            result["source"] = ip_layer.src
            result["destination"] = ip_layer.dst
            result["protocol"] = "IPv6"

            result["details"].extend([
                f"IPv6 Source: {ip_layer.src}",
                f"IPv6 Destination: {ip_layer.dst}",
                f"Hop Limit: {ip_layer.hlim}",
                f"Payload Length: {ip_layer.plen}"
            ])

        # -----------------------------
        # ARP information
        # -----------------------------

        elif ARP in packet:

            arp_layer = packet[ARP]

            result["source"] = arp_layer.psrc
            result["destination"] = arp_layer.pdst
            result["protocol"] = "ARP"

            result["details"].extend([
                f"ARP Operation: {arp_layer.op}",
                f"Sender MAC: {arp_layer.hwsrc}",
                f"Sender IP: {arp_layer.psrc}",
                f"Target MAC: {arp_layer.hwdst}",
                f"Target IP: {arp_layer.pdst}"
            ])

        # -----------------------------
        # TCP information
        # -----------------------------

        if TCP in packet:

            tcp_layer = packet[TCP]

            result["protocol"] = "TCP"
            result["source_port"] = tcp_layer.sport
            result["destination_port"] = tcp_layer.dport

            result["tcp_flags"] = str(tcp_layer.flags)

            result["tcp_syn"] = bool(tcp_layer.flags & 0x02)
            result["tcp_ack"] = bool(tcp_layer.flags & 0x10)
            result["tcp_fin"] = bool(tcp_layer.flags & 0x01)
            result["tcp_rst"] = bool(tcp_layer.flags & 0x04)

            result["details"].extend([
                f"TCP Source Port: {tcp_layer.sport}",
                f"TCP Destination Port: {tcp_layer.dport}",
                f"TCP Flags: {tcp_layer.flags}",
                f"Sequence Number: {tcp_layer.seq}",
                f"Acknowledgment Number: {tcp_layer.ack}",
                f"Window Size: {tcp_layer.window}"
            ])

        # -----------------------------
        # UDP information
        # -----------------------------

        elif UDP in packet:

            udp_layer = packet[UDP]

            result["protocol"] = "UDP"
            result["source_port"] = udp_layer.sport
            result["destination_port"] = udp_layer.dport

            result["details"].extend([
                f"UDP Source Port: {udp_layer.sport}",
                f"UDP Destination Port: {udp_layer.dport}",
                f"UDP Length: {udp_layer.len}"
            ])

        # -----------------------------
        # ICMP information
        # -----------------------------

        elif ICMP in packet:

            icmp_layer = packet[ICMP]

            result["protocol"] = "ICMP"

            result["details"].extend([
                f"ICMP Type: {icmp_layer.type}",
                f"ICMP Code: {icmp_layer.code}"
            ])

        # -----------------------------
        # DNS information
        # -----------------------------

        if DNS in packet:

            dns_layer = packet[DNS]

            result["details"].append(
                f"DNS Transaction ID: {dns_layer.id}"
            )

            result["details"].append(
                f"DNS Query/Response: "
                f"{'Response' if dns_layer.qr else 'Query'}"
            )

            if dns_layer.qd is not None:

                try:

                    query_name = dns_layer.qd.qname.decode(
                        errors="replace"
                    )

                    result["dns_query"] = query_name

                    result["details"].append(
                        f"DNS Query Name: {query_name}"
                    )

                except Exception:
                    pass

        # -----------------------------
        # Raw packet bytes
        # -----------------------------

        raw_data = bytes(packet)

        result["raw_hex"] = raw_data.hex(" ")

        result["raw_ascii"] = "".join(
            chr(byte) if 32 <= byte <= 126 else "."
            for byte in raw_data
        )

        # -----------------------------
        # Payload information
        # -----------------------------

        if Raw in packet:

            payload = packet[Raw].load

            result["details"].append(
                f"Payload Size: {len(payload)} bytes"
            )

        return result

    def get_summary(self, packet):
        """Return a short packet summary."""

        result = self.analyze(packet)

        if "error" in result:
            return result["error"]

        return (
            f"{result['source']} -> "
            f"{result['destination']} | "
            f"{result['protocol']} | "
            f"{result['packet_size']} bytes"
        )


if __name__ == "__main__":

    from scapy.all import Ether, IP, TCP

    analyzer = PacketAnalyzer()

    # Create a harmless sample packet for testing
    sample_packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=80, flags="S")
    )

    result = analyzer.analyze(sample_packet)

    print("NetGuard Packet Analyzer Test")
    print("-" * 40)

    for key, value in result.items():
        if key != "raw_hex":
            print(f"{key}: {value}")

    print("\nAnalyzer test completed successfully.")
