
class RiskAssessment:
    """
    NetGuard cybersecurity risk assessment module.

    Provides asset identification, threat analysis,
    vulnerability identification and CIA mapping.
    """

    def __init__(self):

        # -----------------------------------
        # 1. System Assets
        # -----------------------------------

        self.assets = [

            {
                "id": 1,
                "name": "Network Router",
                "category": "Network Hardware",
                "confidentiality": "Low",
                "integrity": "High",
                "availability": "High",
                "description": "Routes network traffic between devices."
            },

            {
                "id": 2,
                "name": "Network Switch",
                "category": "Network Hardware",
                "confidentiality": "Low",
                "integrity": "High",
                "availability": "High",
                "description": "Connects devices within a local network."
            },

            {
                "id": 3,
                "name": "Windows Computer",
                "category": "Endpoint",
                "confidentiality": "High",
                "integrity": "High",
                "availability": "High",
                "description": "Runs the NetGuard monitoring application."
            },

            {
                "id": 4,
                "name": "Network Traffic Data",
                "category": "Information",
                "confidentiality": "High",
                "integrity": "High",
                "availability": "Medium",
                "description": "Contains captured packet metadata."
            },

            {
                "id": 5,
                "name": "Database",
                "category": "Information System",
                "confidentiality": "High",
                "integrity": "High",
                "availability": "High",
                "description": "Stores packets, alerts and activity logs."
            },

            {
                "id": 6,
                "name": "Firewall Configuration",
                "category": "Security Configuration",
                "confidentiality": "Medium",
                "integrity": "High",
                "availability": "High",
                "description": "Controls permitted and blocked connections."
            },

            {
                "id": 7,
                "name": "User Credentials",
                "category": "Authentication",
                "confidentiality": "High",
                "integrity": "High",
                "availability": "Medium",
                "description": "Protects access to systems and services."
            },

            {
                "id": 8,
                "name": "Application Source Code",
                "category": "Software",
                "confidentiality": "Medium",
                "integrity": "High",
                "availability": "Medium",
                "description": "Contains NetGuard application code."
            },

            {
                "id": 9,
                "name": "Security Alerts",
                "category": "Security Information",
                "confidentiality": "Medium",
                "integrity": "High",
                "availability": "High",
                "description": "Records suspicious network activities."
            },

            {
                "id": 10,
                "name": "Network Interfaces",
                "category": "Hardware Interface",
                "confidentiality": "Low",
                "integrity": "High",
                "availability": "High",
                "description": "Provides network connectivity to devices."
            }
        ]

        # -----------------------------------
        # 2. Security Threats
        # -----------------------------------

        self.threats = [

            {
                "id": 1,
                "name": "Denial of Service",
                "category": "Availability",
                "description": "Overloads a network service with traffic.",
                "impact": "Service disruption"
            },

            {
                "id": 2,
                "name": "Malware Infection",
                "category": "Malicious Software",
                "description": "Malicious software compromises a system.",
                "impact": "Data theft or system damage"
            },

            {
                "id": 3,
                "name": "Phishing",
                "category": "Social Engineering",
                "description": "Tricks users into revealing sensitive information.",
                "impact": "Credential compromise"
            },

            {
                "id": 4,
                "name": "Unauthorized Access",
                "category": "Access Threat",
                "description": "An unauthorized user accesses protected resources.",
                "impact": "Data exposure"
            },

            {
                "id": 5,
                "name": "Packet Sniffing",
                "category": "Network Attack",
                "description": "Network traffic is captured without authorization.",
                "impact": "Confidentiality loss"
            },

            {
                "id": 6,
                "name": "IP Spoofing",
                "category": "Network Attack",
                "description": "An attacker forges packet source addresses.",
                "impact": "Trust and authentication abuse"
            },

            {
                "id": 7,
                "name": "Insider Threat",
                "category": "Human Threat",
                "description": "An authorized person misuses access.",
                "impact": "Data misuse"
            },

            {
                "id": 8,
                "name": "Ransomware",
                "category": "Malware",
                "description": "Malware encrypts or blocks access to files.",
                "impact": "Data unavailability"
            },

            {
                "id": 9,
                "name": "Man-in-the-Middle",
                "category": "Network Attack",
                "description": "An attacker intercepts communications.",
                "impact": "Data interception or modification"
            },

            {
                "id": 10,
                "name": "Data Leakage",
                "category": "Information Threat",
                "description": "Sensitive information is exposed.",
                "impact": "Confidentiality loss"
            }
        ]

        # -----------------------------------
        # 3. Security Vulnerabilities
        # -----------------------------------

        self.vulnerabilities = [

            {
                "id": 1,
                "name": "Weak Passwords",
                "severity": "High",
                "description": "Easily guessed authentication credentials.",
                "safeguard": "Use strong passwords and MFA."
            },

            {
                "id": 2,
                "name": "Outdated Software",
                "severity": "High",
                "description": "Unpatched software may contain known flaws.",
                "safeguard": "Apply security updates."
            },

            {
                "id": 3,
                "name": "Open Network Ports",
                "severity": "Medium",
                "description": "Unnecessary exposed network services.",
                "safeguard": "Disable unused services and restrict ports."
            },

            {
                "id": 4,
                "name": "Missing Encryption",
                "severity": "High",
                "description": "Sensitive data is transmitted or stored without encryption.",
                "safeguard": "Use TLS and authenticated encryption."
            },

            {
                "id": 5,
                "name": "Poor Access Control",
                "severity": "High",
                "description": "Users have excessive permissions.",
                "safeguard": "Apply least privilege."
            },

            {
                "id": 6,
                "name": "Unpatched Firewall",
                "severity": "High",
                "description": "Firewall software or rules are outdated.",
                "safeguard": "Maintain updates and review firewall rules."
            },

            {
                "id": 7,
                "name": "Insecure Wi-Fi",
                "severity": "High",
                "description": "Wireless networks use weak security settings.",
                "safeguard": "Use WPA2-AES or WPA3."
            },

            {
                "id": 8,
                "name": "Insufficient Logging",
                "severity": "Medium",
                "description": "Security events are not adequately recorded.",
                "safeguard": "Enable monitoring and centralized logging."
            },

            {
                "id": 9,
                "name": "Input Validation Failure",
                "severity": "High",
                "description": "Applications accept unsafe or unexpected input.",
                "safeguard": "Validate and safely process user input."
            },

            {
                "id": 10,
                "name": "No Backup Strategy",
                "severity": "High",
                "description": "Important information has no reliable recovery copy.",
                "safeguard": "Maintain tested and protected backups."
            }
        ]

        # -----------------------------------
        # 4. Fifteen Security Rules
        # -----------------------------------

        self.security_rules = [

            "Use strong passwords and enable multi-factor authentication.",

            "Keep operating systems and applications updated.",

            "Restrict access according to least privilege.",

            "Use firewalls to control network traffic.",

            "Encrypt sensitive information during transmission.",

            "Protect stored sensitive information using encryption.",

            "Disable unnecessary network services and ports.",

            "Monitor network traffic for suspicious activity.",

            "Maintain regular and tested data backups.",

            "Install and update trusted endpoint protection.",

            "Use secure Wi-Fi encryption such as WPA2 or WPA3.",

            "Validate application inputs to prevent injection attacks.",

            "Record and review important security events.",

            "Avoid opening suspicious links and attachments.",

            "Review user accounts and security permissions regularly."
        ]

    # -----------------------------------
    # Retrieve assessment information
    # -----------------------------------

    def get_assets(self):
        return self.assets.copy()

    def get_threats(self):
        return self.threats.copy()

    def get_vulnerabilities(self):
        return self.vulnerabilities.copy()

    def get_security_rules(self):
        return self.security_rules.copy()

    # -----------------------------------
    # CIA Analysis
    # -----------------------------------

    def get_cia_summary(self):

        summary = {
            "Confidentiality": [],
            "Integrity": [],
            "Availability": []
        }

        for asset in self.assets:

            summary["Confidentiality"].append({
                "asset": asset["name"],
                "level": asset["confidentiality"]
            })

            summary["Integrity"].append({
                "asset": asset["name"],
                "level": asset["integrity"]
            })

            summary["Availability"].append({
                "asset": asset["name"],
                "level": asset["availability"]
            })

        return summary

    # -----------------------------------
    # Risk Level Calculation
    # -----------------------------------

    def calculate_risk(self, likelihood, impact):

        likelihood = max(1, min(int(likelihood), 5))
        impact = max(1, min(int(impact), 5))

        score = likelihood * impact

        if score >= 15:
            level = "Critical"

        elif score >= 10:
            level = "High"

        elif score >= 5:
            level = "Medium"

        else:
            level = "Low"

        return {
            "likelihood": likelihood,
            "impact": impact,
            "score": score,
            "level": level
        }

    # -----------------------------------
    # Complete Assessment Summary
    # -----------------------------------

    def get_summary(self):

        return {
            "total_assets": len(self.assets),
            "total_threats": len(self.threats),
            "total_vulnerabilities": len(self.vulnerabilities),
            "total_security_rules": len(self.security_rules),
            "cia_analysis": self.get_cia_summary()
        }


if __name__ == "__main__":

    assessment = RiskAssessment()

    summary = assessment.get_summary()

    print("=" * 50)
    print("       NETGUARD RISK ASSESSMENT")
    print("=" * 50)

    print(f"Assets: {summary['total_assets']}")
    print(f"Threats: {summary['total_threats']}")
    print(f"Vulnerabilities: {summary['total_vulnerabilities']}")
    print(f"Security Rules: {summary['total_security_rules']}")

    print("\nCIA Analysis:")

    for category, records in summary["cia_analysis"].items():

        print(f"\n{category}:")

        for record in records:
            print(
                f"  {record['asset']}: {record['level']}"
            )

    print("\nExample Risk Calculation:")

    print(assessment.calculate_risk(4, 5))

    print("\nRisk assessment module completed successfully.")
