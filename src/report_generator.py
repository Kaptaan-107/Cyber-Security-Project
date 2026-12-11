
import csv
import os
from datetime import datetime
from collections import Counter

from database import (
    get_all_packets,
    get_all_alerts,
    get_all_activities
)


class ReportGenerator:
    """
    NetGuard reporting and export module.

    Supports:
    1. Packet CSV export
    2. Alert CSV export
    3. Complete HTML security reports
    """

    def __init__(self, output_directory="reports"):

        self.output_directory = output_directory

        os.makedirs(
            self.output_directory,
            exist_ok=True
        )

    # -----------------------------------
    # FILE NAME GENERATION
    # -----------------------------------

    def _generate_filename(self, prefix, extension):

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        return os.path.join(
            self.output_directory,
            f"{prefix}_{timestamp}.{extension}"
        )

    # -----------------------------------
    # PACKET CSV EXPORT
    # -----------------------------------

    def export_packets_csv(self, limit=5000):

        packets = get_all_packets(limit)

        file_path = self._generate_filename(
            "NetGuard_Packets",
            "csv"
        )

        headers = [
            "ID",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Packet Size",
            "Capture Time"
        ]

        with open(
            file_path,
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.writer(file)

            writer.writerow(headers)

            for packet in packets:

                writer.writerow(packet)

        return {
            "success": True,
            "file_path": os.path.abspath(file_path),
            "records": len(packets)
        }

    # -----------------------------------
    # ALERT CSV EXPORT
    # -----------------------------------

    def export_alerts_csv(self, limit=5000):

        alerts = get_all_alerts(limit)

        file_path = self._generate_filename(
            "NetGuard_Alerts",
            "csv"
        )

        headers = [
            "ID",
            "Alert Message",
            "Alert Time"
        ]

        with open(
            file_path,
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.writer(file)

            writer.writerow(headers)

            for alert in alerts:

                writer.writerow(alert)

        return {
            "success": True,
            "file_path": os.path.abspath(file_path),
            "records": len(alerts)
        }

    # -----------------------------------
    # HTML SECURITY REPORT
    # -----------------------------------

    def generate_html_report(self):

        packets = get_all_packets(5000)
        alerts = get_all_alerts(5000)
        activities = get_all_activities(5000)

        protocol_counts = Counter(
            str(packet[3])
            for packet in packets
        )

        total_bytes = sum(
            int(packet[4] or 0)
            for packet in packets
        )

        total_packets = len(packets)

        generated_at = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        file_path = self._generate_filename(
            "NetGuard_Security_Report",
            "html"
        )

        def escape(value):
            """Prevent database content from becoming HTML markup."""

            import html

            return html.escape(
                str(value if value is not None else ""),
                quote=True
            )

        # Protocol table
        protocol_rows = ""

        for protocol, count in protocol_counts.most_common():

            protocol_rows += f"""
                <tr>
                    <td>{escape(protocol)}</td>
                    <td>{count}</td>
                </tr>
            """

        if not protocol_rows:

            protocol_rows = """
                <tr>
                    <td colspan="2">No packet data available</td>
                </tr>
            """

        # Packet table
        packet_rows = ""

        for packet in packets[:200]:

            packet_rows += f"""
                <tr>
                    <td>{escape(packet[0])}</td>
                    <td>{escape(packet[1])}</td>
                    <td>{escape(packet[2])}</td>
                    <td>{escape(packet[3])}</td>
                    <td>{escape(packet[4])}</td>
                    <td>{escape(packet[5])}</td>
                </tr>
            """

        if not packet_rows:

            packet_rows = """
                <tr>
                    <td colspan="6">No packets recorded</td>
                </tr>
            """

        # Alert table
        alert_rows = ""

        for alert in alerts[:200]:

            alert_rows += f"""
                <tr>
                    <td>{escape(alert[0])}</td>
                    <td>{escape(alert[1])}</td>
                    <td>{escape(alert[2])}</td>
                </tr>
            """

        if not alert_rows:

            alert_rows = """
                <tr>
                    <td colspan="3">No security alerts recorded</td>
                </tr>
            """

        # Activity table
        activity_rows = ""

        for activity in activities[:200]:

            activity_rows += f"""
                <tr>
                    <td>{escape(activity[0])}</td>
                    <td>{escape(activity[1])}</td>
                    <td>{escape(activity[2])}</td>
                    <td>{escape(activity[3])}</td>
                </tr>
            """

        if not activity_rows:

            activity_rows = """
                <tr>
                    <td colspan="4">No activities recorded</td>
                </tr>
            """

        html_content = f"""
<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>NetGuard Security Report</title>

<style>

body {{
    font-family: Arial, sans-serif;
    background: #f3f6fb;
    color: #1e293b;
    margin: 0;
    padding: 30px;
}}

.container {{
    max-width: 1150px;
    margin: auto;
}}

header {{
    background: #10243a;
    color: white;
    padding: 30px;
    border-radius: 12px;
    margin-bottom: 25px;
}}

header h1 {{
    margin: 0;
    color: #38d9c4;
}}

header p {{
    margin-bottom: 0;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 15px;
    margin-bottom: 25px;
}}

.card {{
    background: white;
    padding: 22px;
    border-radius: 10px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.06);
}}

.card h2 {{
    margin: 0;
    font-size: 28px;
    color: #0f766e;
}}

.card p {{
    color: #64748b;
    margin-bottom: 0;
}}

section {{
    background: white;
    padding: 22px;
    border-radius: 10px;
    margin-bottom: 22px;
    overflow-x: auto;
}}

h2 {{
    color: #10243a;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 15px;
}}

th, td {{
    padding: 11px;
    text-align: left;
    border-bottom: 1px solid #e2e8f0;
    font-size: 13px;
}}

th {{
    background: #eaf2f8;
    color: #10243a;
}}

tr:hover {{
    background: #f8fafc;
}}

footer {{
    text-align: center;
    color: #64748b;
    padding: 20px;
}}

</style>

</head>

<body>

<div class="container">

<header>

<h1>NetGuard Security Report</h1>

<p>Network Traffic Analysis, Anomaly Detection and Firewall Management</p>

<p>Generated: {escape(generated_at)}</p>

</header>

<div class="cards">

<div class="card">
<h2>{total_packets}</h2>
<p>Total Packets Recorded</p>
</div>

<div class="card">
<h2>{len(alerts)}</h2>
<p>Security Alerts</p>
</div>

<div class="card">
<h2>{total_bytes:,}</h2>
<p>Total Recorded Bytes</p>
</div>

<div class="card">
<h2>{len(activities)}</h2>
<p>Activity Records</p>
</div>

</div>

<section>

<h2>Protocol Distribution</h2>

<table>

<tr>
<th>Protocol</th>
<th>Packet Count</th>
</tr>

{protocol_rows}

</table>

</section>

<section>

<h2>Captured Network Packets</h2>

<p>Showing up to 200 recent packet records.</p>

<table>

<tr>
<th>ID</th>
<th>Source IP</th>
<th>Destination IP</th>
<th>Protocol</th>
<th>Size</th>
<th>Capture Time</th>
</tr>

{packet_rows}

</table>

</section>

<section>

<h2>Security Alerts</h2>

<table>

<tr>
<th>ID</th>
<th>Alert Message</th>
<th>Alert Time</th>
</tr>

{alert_rows}

</table>

</section>

<section>

<h2>Application Activity Logs</h2>

<table>

<tr>
<th>ID</th>
<th>Activity</th>
<th>Details</th>
<th>Time</th>
</tr>

{activity_rows}

</table>

</section>

<footer>

NetGuard | Educational Cybersecurity Project

</footer>

</div>

</body>
</html>
"""

        with open(
            file_path,
            "w",
            encoding="utf-8"
        ) as file:

            file.write(html_content)

        return {
            "success": True,
            "file_path": os.path.abspath(file_path),
            "packets": total_packets,
            "alerts": len(alerts),
            "activities": len(activities)
        }

    # -----------------------------------
    # COMPLETE MODULE SUMMARY
    # -----------------------------------

    def get_summary(self):

        return {
            "output_directory": os.path.abspath(
                self.output_directory
            ),
            "supported_formats": [
                "CSV",
                "HTML"
            ],
            "packet_export": True,
            "alert_export": True,
            "security_report": True
        }


if __name__ == "__main__":

    from database import initialize_database

    initialize_database()

    generator = ReportGenerator()

    print("=" * 55)
    print("       NETGUARD REPORT GENERATOR")
    print("=" * 55)

    summary = generator.get_summary()

    print("\nSupported Formats:")

    for file_format in summary["supported_formats"]:
        print(" -", file_format)

    print("\nExporting packet records...")

    packet_result = generator.export_packets_csv()

    print("Success:", packet_result["success"])
    print("Records:", packet_result["records"])
    print("File:", packet_result["file_path"])

    print("\nExporting alert records...")

    alert_result = generator.export_alerts_csv()

    print("Success:", alert_result["success"])
    print("Records:", alert_result["records"])
    print("File:", alert_result["file_path"])

    print("\nGenerating HTML security report...")

    report_result = generator.generate_html_report()

    print("Success:", report_result["success"])
    print("Packets:", report_result["packets"])
    print("Alerts:", report_result["alerts"])
    print("Activities:", report_result["activities"])
    print("File:", report_result["file_path"])

    print("\n" + "=" * 55)
    print("Report generator test completed successfully.")
