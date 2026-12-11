
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP

from collections import Counter
from datetime import datetime

import time
import threading


# -----------------------------------
# CONFIGURATION
# -----------------------------------

PACKET_LIMIT = 100

HIGH_PACKET_RATE = 50

total_packets = 0
total_bytes = 0

protocol_counts = Counter()
source_counts = Counter()

start_time = None

lock = threading.Lock()


# -----------------------------------
# PACKET PROCESSING
# -----------------------------------

def show_packet(packet):

    global total_packets, total_bytes

    if IP in packet:

        source = packet[IP].src
        destination = packet[IP].dst

    elif IPv6 in packet:

        source = packet[IPv6].src
        destination = packet[IPv6].dst

    elif ARP in packet:

        source = packet[ARP].psrc
        destination = packet[ARP].pdst

    else:

        return

    size = len(packet)

    if TCP in packet:
        protocol = "TCP"

    elif UDP in packet:
        protocol = "UDP"

    elif ICMP in packet:
        protocol = "ICMP"

    elif ARP in packet:
        protocol = "ARP"

    elif IPv6 in packet:
        protocol = "IPv6"

    else:
        protocol = "Other"

    timestamp = datetime.now().strftime("%H:%M:%S")

    with lock:

        total_packets += 1
        total_bytes += size

        source_counts[source] += 1
        protocol_counts[protocol] += 1

    print(
        f"[{timestamp}] "
        f"{source} -> {destination} | "
        f"{protocol} | {size} bytes"
    )


# -----------------------------------
# FINAL SUMMARY
# -----------------------------------

def print_summary():

    elapsed_time = time.time() - start_time

    if elapsed_time <= 0:
        elapsed_time = 1

    with lock:

        packet_count = total_packets
        byte_count = total_bytes

        protocols = protocol_counts.copy()
        sources = source_counts.copy()

    packet_rate = packet_count / elapsed_time

    print("\n" + "=" * 55)
    print("       NETGUARD NETWORK SUMMARY")
    print("=" * 55)

    print("\nTotal Packets:", packet_count)

    print("Total Bytes:", byte_count)

    print("Monitoring Duration:", round(elapsed_time, 2), "seconds")

    print("Average Packet Rate:", round(packet_rate, 2), "packets/sec")

    print("\nProtocol Distribution:")

    if protocols:

        for protocol, count in protocols.most_common():

            print(f"  {protocol}: {count}")

    else:

        print("  No packets captured.")

    print("\nTop 5 Source IP Addresses:")

    if sources:

        for source, count in sources.most_common(5):

            print(f"  {source}: {count} packets")

    else:

        print("  No source addresses recorded.")

    if packet_rate > HIGH_PACKET_RATE:

        print("\nWARNING: High average packet rate detected.")

        print(
            "This is a traffic indicator, not proof of an attack."
        )

    print("\n" + "=" * 55)
    print("Monitoring session completed.")


# -----------------------------------
# MAIN MONITOR
# -----------------------------------

def main():

    global start_time

    print("=" * 55)
    print("       NETGUARD STANDALONE MONITOR")
    print("=" * 55)

    print("\nLive Network Traffic Monitoring")

    print("Packet Limit:", PACKET_LIMIT)

    print("\nOnly monitor networks you are authorized to inspect.")

    print("\nStarting packet capture...")

    start_time = time.time()

    try:

        sniff(
            prn=show_packet,
            count=PACKET_LIMIT,
            store=False
        )

    except PermissionError:

        print("\nPermission denied.")

        print(
            "Try running VS Code or PowerShell as Administrator."
        )

    except KeyboardInterrupt:

        print("\nMonitoring stopped by user.")

    except Exception as error:

        print("\nPacket capture error:", error)

    finally:

        print_summary()


if __name__ == "__main__":

    main()
