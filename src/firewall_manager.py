
import ctypes
import ipaddress
import platform
import subprocess

from database import initialize_database, save_activity


class FirewallManager:
    """
    NetGuard Windows Defender Firewall Manager.

    Designed for Windows 10.

    Only manages firewall rules with the NetGuard prefix.
    Never disables Windows Defender Firewall.
    """

    RULE_PREFIX = "NetGuard_"
    FIREWALL_PROFILE = "any"

    def __init__(self):

        self.system = platform.system()

        if self.system != "Windows":
            raise OSError(
                "NetGuard Firewall Manager requires Windows."
            )

        initialize_database()

    # -----------------------------------
    # ADMINISTRATOR CHECK
    # -----------------------------------

    def is_admin(self):

        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())

        except Exception:
            return False

    # -----------------------------------
    # WINDOWS FIREWALL STATUS
    # -----------------------------------

    def get_firewall_status(self):

        result = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "show",
                "allprofiles"
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15
        )

        if result.returncode != 0:

            return {
                "success": False,
                "status": "Unknown",
                "details": result.stderr.strip()
            }

        output = result.stdout

        enabled_count = output.lower().count(
            "state                                 on"
        )

        if enabled_count >= 3:

            status = "Enabled"

        elif "state" in output.lower():

            status = "Check Windows Firewall"

        else:

            status = "Unknown"

        return {
            "success": True,
            "status": status,
            "details": output
        }

    # -----------------------------------
    # IP ADDRESS VALIDATION
    # -----------------------------------

    def validate_ip(self, ip_address):

        try:

            address = ipaddress.ip_address(
                str(ip_address).strip()
            )

            if address.version != 4:
                return False

            if address.is_unspecified:
                return False

            if address.is_multicast:
                return False

            return True

        except ValueError:

            return False

    # -----------------------------------
    # RULE NAME GENERATION
    # -----------------------------------

    def _generate_rule_name(self, ip_address):

        safe_ip = str(ip_address).replace(".", "_")

        return f"{self.RULE_PREFIX}Block_{safe_ip}"

    # -----------------------------------
    # RUN NETSH COMMAND
    # -----------------------------------

    def _run_netsh(self, arguments):

        try:

            result = subprocess.run(
                ["netsh", "advfirewall", *arguments],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20
            )

            return {
                "success": result.returncode == 0,
                "output": result.stdout.strip(),
                "error": result.stderr.strip(),
                "returncode": result.returncode
            }

        except subprocess.TimeoutExpired:

            return {
                "success": False,
                "output": "",
                "error": "Firewall command timed out.",
                "returncode": -1
            }

        except OSError as error:

            return {
                "success": False,
                "output": "",
                "error": str(error),
                "returncode": -1
            }

    # -----------------------------------
    # CREATE BLOCK RULE
    # -----------------------------------

    def block_ip(self, ip_address, confirmed=False):

        ip_address = str(ip_address).strip()

        if not self.validate_ip(ip_address):

            return {
                "success": False,
                "message": "Invalid IPv4 address."
            }

        if not confirmed:

            return {
                "success": False,
                "message": (
                    "User confirmation is required "
                    "before creating a firewall rule."
                )
            }

        if not self.is_admin():

            return {
                "success": False,
                "message": (
                    "Administrator privileges are required. "
                    "Run NetGuard as administrator."
                )
            }

        rule_name = self._generate_rule_name(ip_address)

        # Avoid duplicate rule creation
        existing_rules = self.list_netguard_rules()

        if not existing_rules["success"]:

            return {
                "success": False,
                "message": "Could not check existing firewall rules."
            }

        for rule in existing_rules["rules"]:

            if rule["name"].lower() == rule_name.lower():

                return {
                    "success": False,
                    "message": "This NetGuard rule already exists."
                }

        result = self._run_netsh([
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=out",
            "action=block",
            f"remoteip={ip_address}",
            f"profile={self.FIREWALL_PROFILE}",
            "enable=yes"
        ])

        if result["success"]:

            save_activity(
                "Firewall Rule Created",
                f"Blocked outbound traffic to {ip_address}"
            )

            return {
                "success": True,
                "message": (
                    f"NetGuard firewall rule created for {ip_address}."
                ),
                "rule_name": rule_name
            }

        return {
            "success": False,
            "message": (
                result["error"]
                or result["output"]
                or "Unable to create firewall rule."
            )
        }

    # -----------------------------------
    # LIST NETGUARD RULES
    # -----------------------------------

    def list_netguard_rules(self):

        result = self._run_netsh([
            "firewall",
            "show",
            "rule",
            "name=all",
            "verbose"
        ])

        if not result["success"]:

            return {
                "success": False,
                "rules": [],
                "message": (
                    result["error"]
                    or "Unable to retrieve firewall rules."
                )
            }

        rules = []

        current_rule = {}

        for line in result["output"].splitlines():

            line = line.strip()

            if not line:
                continue

            if line.lower().startswith("rule name:"):

                if current_rule:

                    if current_rule.get("name", "").startswith(
                        self.RULE_PREFIX
                    ):
                        rules.append(current_rule)

                current_rule = {
                    "name": line.split(":", 1)[1].strip()
                }

            elif ":" in line and current_rule:

                key, value = line.split(":", 1)

                current_rule[key.strip().lower()] = value.strip()

        if current_rule:

            if current_rule.get("name", "").startswith(
                self.RULE_PREFIX
            ):
                rules.append(current_rule)

        return {
            "success": True,
            "rules": rules,
            "count": len(rules)
        }

    # -----------------------------------
    # DELETE NETGUARD RULE
    # -----------------------------------

    def remove_rule(self, rule_name, confirmed=False):

        rule_name = str(rule_name).strip()

        if not rule_name.startswith(self.RULE_PREFIX):

            return {
                "success": False,
                "message": (
                    "NetGuard can only delete its own rules."
                )
            }

        if not confirmed:

            return {
                "success": False,
                "message": (
                    "User confirmation is required "
                    "before deleting a firewall rule."
                )
            }

        if not self.is_admin():

            return {
                "success": False,
                "message": (
                    "Administrator privileges are required."
                )
            }

        existing_rules = self.list_netguard_rules()

        if not existing_rules["success"]:

            return {
                "success": False,
                "message": "Unable to verify the requested rule."
            }

        matching_rule = any(
            rule["name"].lower() == rule_name.lower()
            for rule in existing_rules["rules"]
        )

        if not matching_rule:

            return {
                "success": False,
                "message": "NetGuard firewall rule was not found."
            }

        result = self._run_netsh([
            "firewall",
            "delete",
            "rule",
            f"name={rule_name}"
        ])

        if result["success"]:

            save_activity(
                "Firewall Rule Removed",
                f"Removed firewall rule: {rule_name}"
            )

            return {
                "success": True,
                "message": "NetGuard firewall rule removed."
            }

        return {
            "success": False,
            "message": (
                result["error"]
                or result["output"]
                or "Unable to remove firewall rule."
            )
        }

    # -----------------------------------
    # MODULE SUMMARY
    # -----------------------------------

    def get_summary(self):

        rules = self.list_netguard_rules()
        firewall = self.get_firewall_status()

        return {
            "operating_system": self.system,
            "administrator": self.is_admin(),
            "firewall_status": firewall["status"],
            "netguard_rules": (
                rules["count"] if rules["success"] else 0
            )
        }


if __name__ == "__main__":

    try:

        firewall = FirewallManager()

        print("=" * 55)
        print("       NETGUARD FIREWALL MANAGER")
        print("=" * 55)

        summary = firewall.get_summary()

        print("\nOperating System:", summary["operating_system"])

        print(
            "Administrator Privileges:",
            summary["administrator"]
        )

        print(
            "Windows Firewall Status:",
            summary["firewall_status"]
        )

        print(
            "NetGuard Rules:",
            summary["netguard_rules"]
        )

        print("\nExisting NetGuard Rules:")

        rules = firewall.list_netguard_rules()

        if rules["success"]:

            if rules["rules"]:

                for rule in rules["rules"]:
                    print(" -", rule["name"])

            else:

                print("No NetGuard rules currently exist.")

        else:

            print("Could not retrieve firewall rules.")

        print("\nIP Validation Tests:")

        test_addresses = [
            "192.168.1.10",
            "8.8.8.8",
            "999.999.999.999",
            "invalid-address"
        ]

        for address in test_addresses:

            print(
                address,
                "->",
                firewall.validate_ip(address)
            )

        print("\nNo firewall rules were changed during this test.")

        print("\n" + "=" * 55)
        print("Firewall manager test completed successfully.")

    except Exception as error:

        print("Firewall manager error:", error)
