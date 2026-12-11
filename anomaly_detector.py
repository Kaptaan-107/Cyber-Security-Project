
from collections import deque, defaultdict
import time


class AnomalyDetector:
    """
    NetGuard anomaly detection engine.

    Detects:
    1. High overall packet rates.
    2. Unusually high traffic from one source IP.
    3. Possible TCP SYN port scanning.

    Alerts are indicators of suspicious behavior, not proof of an attack.
    """

    def __init__(self):

        # Detection thresholds
        self.packet_rate_limit = 100
        self.source_rate_limit = 40
        self.analysis_window = 5

        # Port scan configuration
        self.port_scan_limit = 10
        self.port_scan_window = 10

        # Alert cooldown
        self.alert_cooldown = 10
        self.last_alert_time = {}

        # Traffic tracking
        self.recent_packets = deque()
        self.recent_sources = defaultdict(deque)
        self.recent_ports = defaultdict(deque)

        # Prevent unlimited tracking entries
        self.max_tracked_sources = 2000

    def _clean_old_records(self, now):
        """Remove expired packet timestamps."""

        while (
            self.recent_packets
            and now - self.recent_packets[0] > self.analysis_window
        ):
            self.recent_packets.popleft()

        for source in list(self.recent_sources):

            records = self.recent_sources[source]

            while (
                records
                and now - records[0] > self.analysis_window
            ):
                records.popleft()

            if not records:
                del self.recent_sources[source]

        for source in list(self.recent_ports):

            records = self.recent_ports[source]

            while (
                records
                and now - records[0][0] > self.port_scan_window
            ):
                records.popleft()

            if not records:
                del self.recent_ports[source]

    def _allow_alert(self, alert_type, now):
        """Check whether an alert can be generated."""

        previous = self.last_alert_time.get(alert_type, 0)

        if now - previous >= self.alert_cooldown:
            self.last_alert_time[alert_type] = now
            return True

        return False

    def check_packet(self, packet):
        """Analyze one packet and return any new alerts."""

        if not isinstance(packet, dict):
            return []

        try:
            now = float(packet.get("timestamp", time.time()))
        except (TypeError, ValueError):
            now = time.time()

        if now <= 0:
            now = time.time()

        source = str(packet.get("source", "")).strip()

        alerts = []

        # Clean expired tracking data
        self._clean_old_records(now)

        # -------------------------------------
        # 1. Overall packet rate detection
        # -------------------------------------

        self.recent_packets.append(now)

        packet_count = len(self.recent_packets)

        if packet_count > self.packet_rate_limit:

            alert_key = "high_packet_rate"

            if self._allow_alert(alert_key, now):

                alerts.append(
                    f"High packet rate detected: "
                    f"{packet_count} packets in "
                    f"{self.analysis_window} seconds."
                )

        # -------------------------------------
        # 2. Source IP traffic detection
        # -------------------------------------

        if source:

            source_packets = self.recent_sources[source]
            source_packets.append(now)

            if len(source_packets) > self.source_rate_limit:

                alert_key = f"high_source_traffic:{source}"

                if self._allow_alert(alert_key, now):

                    alerts.append(
                        f"High traffic from source IP {source}: "
                        f"{len(source_packets)} packets in "
                        f"{self.analysis_window} seconds."
                    )

        # -------------------------------------
        # 3. TCP SYN port scan detection
        # -------------------------------------

        protocol = str(packet.get("protocol", "")).upper()
        destination_port = packet.get("destination_port")
        is_tcp_syn = packet.get("tcp_syn", False)

        if (
            source
            and protocol == "TCP"
            and is_tcp_syn
            and destination_port is not None
        ):

            try:
                destination_port = int(destination_port)

                if not 1 <= destination_port <= 65535:
                    return alerts

            except (TypeError, ValueError):
                return alerts

            port_records = self.recent_ports[source]

            port_records.append((now, destination_port))

            unique_ports = {
                port
                for timestamp, port in port_records
            }

            if len(unique_ports) >= self.port_scan_limit:

                alert_key = f"possible_port_scan:{source}"

                if self._allow_alert(alert_key, now):

                    alerts.append(
                        f"Possible TCP port scan detected from "
                        f"{source}: {len(unique_ports)} different "
                        f"destination ports within "
                        f"{self.port_scan_window} seconds."
                    )

        # -------------------------------------
        # 4. Tracking memory protection
        # -------------------------------------

        if len(self.recent_sources) > self.max_tracked_sources:

            oldest_source = next(iter(self.recent_sources))

            del self.recent_sources[oldest_source]

        if len(self.recent_ports) > self.max_tracked_sources:

            oldest_source = next(iter(self.recent_ports))

            del self.recent_ports[oldest_source]

        # Remove expired cooldown entries
        expired_alerts = [
            key
            for key, timestamp in self.last_alert_time.items()
            if now - timestamp > self.alert_cooldown * 6
        ]

        for key in expired_alerts:
            del self.last_alert_time[key]

        return alerts

    def reset(self):
        """Clear all tracking information."""

        self.recent_packets.clear()
        self.recent_sources.clear()
        self.recent_ports.clear()
        self.last_alert_time.clear()
