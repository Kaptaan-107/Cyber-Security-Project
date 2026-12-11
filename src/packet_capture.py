
import threading
import queue
import time
from datetime import datetime

from scapy.all import (
    sniff,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ARP,
    ICMPv6EchoRequest,
    ICMPv6EchoReply
)


class PacketCapture:
    """
    NetGuard live packet capture engine.

    Captures authorized network traffic and places packet
    information into a thread-safe queue for GUI processing.
    """

    def __init__(self, interface=None, packet_queue=None):

        self.interface = interface

        self.packet_queue = (
            packet_queue if packet_queue is not None
            else queue.Queue(maxsize=10000)
        )

        self.running = threading.Event()
        self.capture_thread = None

        self.total_packets = 0
        self.total_bytes = 0

        self.dropped_packets = 0
        self.start_time = None

        self.lock = threading.Lock()

    def extract_packet_info(self, packet):
        """Extract useful metadata from a captured packet."""

        info = {
            "source": "",
            "destination": "",
            "protocol": "Other",
            "size": len(packet),
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp": time.time(),
            "source_port": None,
            "destination_port": None,
            "tcp_syn": False
        }

        # IPv4
        if IP in packet:

            info["source"] = packet[IP].src
            info["destination"] = packet[IP].dst

        # IPv6
        elif IPv6 in packet:

            info["source"] = packet[IPv6].src
            info["destination"] = packet[IPv6].dst

        # ARP
        elif ARP in packet:

            info["source"] = packet[ARP].psrc
            info["destination"] = packet[ARP].pdst
            info["protocol"] = "ARP"

            return info

        else:
            return info

        # Transport protocols
        if TCP in packet:

            info["protocol"] = "TCP"
            info["source_port"] = int(packet[TCP].sport)
            info["destination_port"] = int(packet[TCP].dport)

            info["tcp_syn"] = bool(
                packet[TCP].flags & 0x02
            )

        elif UDP in packet:

            info["protocol"] = "UDP"
            info["source_port"] = int(packet[UDP].sport)
            info["destination_port"] = int(packet[UDP].dport)

        elif ICMP in packet:

            info["protocol"] = "ICMP"

        elif (
            ICMPv6EchoRequest in packet
            or ICMPv6EchoReply in packet
        ):

            info["protocol"] = "ICMPv6"

        elif IPv6 in packet:

            info["protocol"] = "IPv6"

        elif IP in packet:

            info["protocol"] = "IP"

        return info

    def packet_callback(self, packet):
        """Process each packet received by Scapy."""

        try:

            info = self.extract_packet_info(packet)

            with self.lock:

                self.total_packets += 1
                self.total_bytes += len(packet)

            try:

                self.packet_queue.put_nowait((info, packet))

            except queue.Full:

                with self.lock:
                    self.dropped_packets += 1

        except Exception as error:

            print(f"Packet processing error: {error}")

    def capture_loop(self):
        """Run Scapy capture in the background thread."""

        self.start_time = time.time()

        try:

            while self.running.is_set():

                sniff(
                    iface=self.interface,
                    prn=self.packet_callback,
                    timeout=1,
                    store=False
                )

        except Exception as error:

            print(f"Packet capture error: {error}")

        finally:

            self.running.clear()

    def start_capture(self):
        """Start live packet capture."""

        if self.running.is_set():
            return False

        if (
            self.capture_thread is not None
            and self.capture_thread.is_alive()
        ):
            return False

        self.running.set()

        self.capture_thread = threading.Thread(
            target=self.capture_loop,
            daemon=True
        )

        self.capture_thread.start()

        return True

    def stop_capture(self):
        """Stop live packet capture safely."""

        self.running.clear()

        if (
            self.capture_thread is not None
            and self.capture_thread.is_alive()
            and threading.current_thread() != self.capture_thread
        ):

            self.capture_thread.join(timeout=3)

    def get_statistics(self):
        """Return current capture statistics."""

        with self.lock:

            elapsed = (
                time.time() - self.start_time
                if self.start_time is not None
                else 0
            )

            return {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "dropped_packets": self.dropped_packets,
                "duration": round(elapsed, 2),
                "packet_rate": (
                    round(self.total_packets / elapsed, 2)
                    if elapsed > 0
                    else 0
                )
            }

    def get_packet_queue(self):
        """Return the packet queue for GUI processing."""

        return self.packet_queue

    def clear_statistics(self):
        """Reset capture counters."""

        with self.lock:

            self.total_packets = 0
            self.total_bytes = 0
            self.dropped_packets = 0
            self.start_time = time.time()


if __name__ == "__main__":

    print("NetGuard Packet Capture Module")
    print("This module is designed to be used by main.py.")
    print("Use only on networks you are authorized to monitor.")
