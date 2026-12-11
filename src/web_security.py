
import sqlite3
import html
import secrets


class WebSecurity:
    """
    NetGuard web application security analysis module.

    Provides educational attack analysis and safe
    demonstrations of defensive security techniques.
    """

    def __init__(self):

        self.attacks = [

            {
                "id": 1,
                "name": "SQL Injection",
                "short_name": "SQLi",
                "category": "Injection Attack",

                "description": (
                    "SQL Injection occurs when an application "
                    "places untrusted input directly into an "
                    "SQL query, potentially allowing database "
                    "commands to be manipulated."
                ),

                "causes": [
                    "Unsafe SQL query construction",
                    "Missing input validation",
                    "Direct string concatenation in SQL queries"
                ],

                "indicators": [
                    "Unexpected database errors",
                    "Unusual database queries",
                    "Unexpected database responses"
                ],

                "impact": [
                    "Unauthorized data access",
                    "Data modification",
                    "Potential data deletion"
                ],

                "safeguards": [
                    "Use parameterized SQL queries.",
                    "Validate user input.",
                    "Apply least-privilege database permissions.",
                    "Avoid exposing detailed database errors."
                ],

                "cia_impact": {
                    "Confidentiality": "High",
                    "Integrity": "High",
                    "Availability": "Medium"
                }
            },

            {
                "id": 2,
                "name": "Cross-Site Scripting",
                "short_name": "XSS",
                "category": "Client-Side Injection",

                "description": (
                    "Cross-Site Scripting occurs when an "
                    "application includes untrusted content "
                    "in a webpage without proper output encoding."
                ),

                "causes": [
                    "Missing output encoding",
                    "Unsafe handling of user-generated content",
                    "Insecure HTML rendering"
                ],

                "indicators": [
                    "Unexpected script execution",
                    "Suspicious injected page content",
                    "Unexpected browser behavior"
                ],

                "impact": [
                    "Session compromise",
                    "Unauthorized browser actions",
                    "Exposure of user information"
                ],

                "safeguards": [
                    "Encode untrusted output.",
                    "Use a Content Security Policy.",
                    "Avoid unsafe HTML insertion.",
                    "Validate and sanitize input appropriately."
                ],

                "cia_impact": {
                    "Confidentiality": "High",
                    "Integrity": "High",
                    "Availability": "Low"
                }
            },

            {
                "id": 3,
                "name": "Cross-Site Request Forgery",
                "short_name": "CSRF",
                "category": "Request Forgery",

                "description": (
                    "CSRF tricks an authenticated user's browser "
                    "into submitting an unwanted request to a "
                    "website where the user is already signed in."
                ),

                "causes": [
                    "Missing anti-CSRF tokens",
                    "Insufficient request validation",
                    "Inadequate cookie security settings"
                ],

                "indicators": [
                    "Unexpected account changes",
                    "Unrecognized user actions",
                    "Requests without valid CSRF protection"
                ],

                "impact": [
                    "Unauthorized account changes",
                    "Unwanted transactions",
                    "Modification of user settings"
                ],

                "safeguards": [
                    "Use unpredictable CSRF tokens.",
                    "Validate tokens on state-changing requests.",
                    "Configure appropriate SameSite cookie settings.",
                    "Use re-authentication for sensitive operations."
                ],

                "cia_impact": {
                    "Confidentiality": "Medium",
                    "Integrity": "High",
                    "Availability": "Low"
                }
            },

            {
                "id": 4,
                "name": "Broken Authentication",
                "short_name": "Authentication",
                "category": "Authentication Weakness",

                "description": (
                    "Broken authentication occurs when an "
                    "application fails to securely verify users "
                    "or protect their authentication sessions."
                ),

                "causes": [
                    "Weak password policies",
                    "Poor session management",
                    "Missing multi-factor authentication",
                    "Insecure credential storage"
                ],

                "indicators": [
                    "Repeated failed login attempts",
                    "Unexpected session activity",
                    "Unrecognized account access",
                    "Suspicious login locations"
                ],

                "impact": [
                    "Account takeover",
                    "Unauthorized access",
                    "Sensitive information exposure"
                ],

                "safeguards": [
                    "Use strong password policies.",
                    "Store passwords using secure password hashing.",
                    "Enable multi-factor authentication.",
                    "Use secure session cookies.",
                    "Apply login rate limiting."
                ],

                "cia_impact": {
                    "Confidentiality": "High",
                    "Integrity": "High",
                    "Availability": "Medium"
                }
            }
        ]

    # -----------------------------------
    # Retrieve web attack information
    # -----------------------------------

    def get_all_attacks(self):
        return self.attacks.copy()

    def get_attack_by_name(self, name):

        for attack in self.attacks:

            if (
                attack["name"].lower() == name.lower()
                or attack["short_name"].lower() == name.lower()
            ):
                return attack.copy()

        return None

    # -----------------------------------
    # Defensive safeguards
    # -----------------------------------

    def get_safeguards(self, name):

        attack = self.get_attack_by_name(name)

        if attack is None:
            return []

        return attack["safeguards"].copy()

    # -----------------------------------
    # CIA comparison
    # -----------------------------------

    def get_cia_comparison(self):

        return [
            {
                "attack": attack["name"],
                "confidentiality": attack["cia_impact"]["Confidentiality"],
                "integrity": attack["cia_impact"]["Integrity"],
                "availability": attack["cia_impact"]["Availability"]
            }
            for attack in self.attacks
        ]

    # -----------------------------------
    # SQL Injection Prevention Demo
    # -----------------------------------

    def sql_injection_prevention_demo(self, username):

        """
        Demonstrates safe parameterized SQL queries
        using a temporary in-memory SQLite database.
        """

        connection = sqlite3.connect(":memory:")

        try:

            cursor = connection.cursor()

            cursor.execute("""
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    username TEXT,
                    role TEXT
                )
            """)

            cursor.execute("""
                INSERT INTO users (username, role)
                VALUES (?, ?)
            """, ("admin", "Administrator"))

            cursor.execute("""
                INSERT INTO users (username, role)
                VALUES (?, ?)
            """, ("student", "Standard User"))

            # Safe parameterized query
            cursor.execute(
                "SELECT username, role FROM users WHERE username = ?",
                (username,)
            )

            result = cursor.fetchall()

            return {
                "success": True,
                "method": "Parameterized SQL Query",
                "input": username,
                "results": result,
                "message": (
                    "Input was treated as data, not executable SQL."
                )
            }

        finally:

            connection.close()

    # -----------------------------------
    # XSS Output Encoding Demo
    # -----------------------------------

    def xss_output_encoding_demo(self, user_input):

        """
        Safely encodes user input before HTML display.
        """

        safe_output = html.escape(
            str(user_input),
            quote=True
        )

        return {
            "original_input": str(user_input),
            "safe_output": safe_output,
            "message": "HTML special characters were encoded."
        }

    # -----------------------------------
    # CSRF Token Demo
    # -----------------------------------

    def generate_csrf_token(self):

        """
        Generate a cryptographically secure CSRF token.

        A real web application must store the token securely
        and validate it on state-changing requests.
        """

        return secrets.token_urlsafe(32)

    def validate_csrf_token(self, submitted_token, stored_token):

        if not submitted_token or not stored_token:
            return False

        return secrets.compare_digest(
            str(submitted_token),
            str(stored_token)
        )

    # -----------------------------------
    # Complete Summary
    # -----------------------------------

    def get_summary(self):

        return {
            "total_attacks": len(self.attacks),

            "attack_names": [
                attack["name"]
                for attack in self.attacks
            ],

            "total_safeguards": sum(
                len(attack["safeguards"])
                for attack in self.attacks
            )
        }


if __name__ == "__main__":

    security = WebSecurity()

    print("=" * 55)
    print("        NETGUARD WEB SECURITY ANALYSIS")
    print("=" * 55)

    summary = security.get_summary()

    print(f"Web attacks analyzed: {summary['total_attacks']}")
    print(f"Safeguards documented: {summary['total_safeguards']}")

    for attack in security.get_all_attacks():

        print("\n" + "-" * 45)

        print(f"Attack: {attack['name']}")
        print(f"Category: {attack['category']}")

        print("\nDescription:")
        print(attack["description"])

        print("\nSafeguards:")

        for safeguard in attack["safeguards"]:
            print(f"  - {safeguard}")

    # SQL Injection prevention test
    print("\n" + "=" * 55)
    print("SQL INJECTION PREVENTION DEMONSTRATION")
    print("=" * 55)

    sql_result = security.sql_injection_prevention_demo("admin")

    print(sql_result["message"])
    print(f"Query result: {sql_result['results']}")

    # XSS prevention test
    print("\nXSS OUTPUT ENCODING DEMONSTRATION")

    xss_result = security.xss_output_encoding_demo(
        "<script>alert('test')</script>"
    )

    print(f"Original: {xss_result['original_input']}")
    print(f"Encoded: {xss_result['safe_output']}")

    # CSRF test
    print("\nCSRF TOKEN DEMONSTRATION")

    token = security.generate_csrf_token()

    print(
        "Valid token test:",
        security.validate_csrf_token(token, token)
    )

    print(
        "Invalid token test:",
        security.validate_csrf_token("wrong-token", token)
    )

    print("\n" + "=" * 55)
    print("Web security module completed successfully.")
