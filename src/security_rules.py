
from risk_assessment import RiskAssessment


class SecurityRules:
    """
    NetGuard security rules management module.

    Reuses the 15 security rules already defined
    in risk_assessment.py to avoid duplication.
    """

    def __init__(self):

        self.risk_assessment = RiskAssessment()

        self.rules = self._load_rules()

    def _load_rules(self):
        """Load security rules from the risk assessment module."""

        rules = self.risk_assessment.security_rules

        if isinstance(rules, dict):

            return [
                {
                    "id": index + 1,
                    "name": str(name),
                    "description": str(description)
                }
                for index, (name, description) in enumerate(
                    rules.items()
                )
            ]

        if isinstance(rules, (list, tuple)):

            formatted_rules = []

            for index, rule in enumerate(rules):

                if isinstance(rule, dict):

                    formatted_rules.append({
                        "id": rule.get("id", index + 1),
                        "name": rule.get(
                            "name",
                            f"Security Rule {index + 1}"
                        ),
                        "description": rule.get(
                            "description",
                            rule.get("rule", str(rule))
                        )
                    })

                else:

                    formatted_rules.append({
                        "id": index + 1,
                        "name": f"Security Rule {index + 1}",
                        "description": str(rule)
                    })

            return formatted_rules

        raise TypeError(
            "Unsupported security rule format in risk_assessment.py"
        )

    # -----------------------------------
    # GET ALL RULES
    # -----------------------------------

    def get_all_rules(self):

        return [
            rule.copy()
            for rule in self.rules
        ]

    # -----------------------------------
    # GET RULE BY ID
    # -----------------------------------

    def get_rule_by_id(self, rule_id):

        for rule in self.rules:

            if str(rule["id"]) == str(rule_id):

                return rule.copy()

        return None

    # -----------------------------------
    # SEARCH RULES
    # -----------------------------------

    def search_rules(self, keyword):

        keyword = str(keyword).strip().lower()

        if not keyword:
            return self.get_all_rules()

        return [
            rule.copy()
            for rule in self.rules
            if (
                keyword in rule["name"].lower()
                or keyword in rule["description"].lower()
            )
        ]

    # -----------------------------------
    # RULE SUMMARY
    # -----------------------------------

    def get_summary(self):

        return {
            "total_rules": len(self.rules),
            "rules": self.get_all_rules()
        }


if __name__ == "__main__":

    security = SecurityRules()

    summary = security.get_summary()

    print("=" * 55)
    print("       NETGUARD SECURITY RULES")
    print("=" * 55)

    print("\nTotal Security Rules:", summary["total_rules"])

    for rule in security.get_all_rules():

        print("\n-----------------------------------")

        print(
            f"Rule {rule['id']}: {rule['name']}"
        )

        print(
            "Description:",
            rule["description"]
        )

    print("\n" + "=" * 55)
    print("Security rules module completed successfully.")
