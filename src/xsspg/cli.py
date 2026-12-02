
"""
cli.py - Command Line Interface for XSS-PG

Provides:
- Target configuration
- Testing page and input configuration
- Harmless reflection marker generation
- XSS technique catalogue
- Safe demonstrations
- Controlled automated assessments
- Assessment result viewing
- Security report generation

Only authorized localhost targets are supported.
Automated assessments use harmless text markers.
"""

from urllib.parse import urlparse

from .report_manager import generate_security_report

from .payloads import (
    PayloadProfile as MarkerProfile,
    generate_payload as generate_marker,
    list_variants as list_marker_variants,
)

from .payloads3 import (
    PAYLOAD_CATALOG,
    get_payload_metadata,
)

try:
    from .assessment_manager import AssessmentManager
    from .results_log import load_results

except ImportError:
    from assessment_manager import AssessmentManager
    from results_log import load_results


class XSSPGCLI:
    """Main command-line interface for XSS-PG."""

    def __init__(self):
        self.target = None
        self.testing_config = None
        self.results = []

        # Harmless test markers
        self.test_cases = [
            {
                "name": "Basic Reflection Marker",
                "description": (
                    "Checks whether a harmless marker is reflected."
                ),
                "value": "XSSPG_REFLECT_TEST_001",
            },
            {
                "name": "Uppercase Reflection Marker",
                "description": (
                    "Checks whether an uppercase marker is reflected."
                ),
                "value": "XSSPG_REFLECT_TEST_UPPER",
            },
            {
                "name": "Numeric Reflection Marker",
                "description": (
                    "Checks whether a numeric marker is reflected."
                ),
                "value": "XSSPG_REFLECT_TEST_12345",
            },
        ]

    # ==========================================================
    # MAIN MENU
    # ==========================================================

    def display_banner(self):
        print("\n" + "=" * 55)
        print("       XSS-PG - XSS PAYLOAD GENERATOR")
        print("          & AUTOMATED TESTING TOOL")
        print("=" * 55)
        print("[!] Authorized testing only.")
        print("[!] Localhost targets only.")
        print("[!] Automated assessments use harmless text markers.")
        print()

    def display_menu(self):
        print("\n========== XSS-PG MAIN MENU ==========")

        print("[1] Configure Target")
        print("[2] Configure Testing Page & Input")
        print("[3] Choose XSS-PG Category & Run Assessment")
        print("[4] View Assessment Results")
        print("[5] Generate Security Report")
        print("[Q] Quit")

        print("======================================")

    def run(self):
        self.display_banner()

        while True:
            self.display_menu()

            choice = input(
                "\nSelect an option: "
            ).strip().lower()

            if choice == "1":
                self.configure_target()

            elif choice == "2":
                self.configure_testing_page()

            elif choice == "3":
                self.generate_payload_menu()

            elif choice == "4":
                self.view_results()

            elif choice == "5":
                self.generate_report()

            elif choice == "q":
                print("\n[*] Exiting XSS-PG.")
                break

            else:
                print("\n[!] Invalid option. Please try again.")

    # ==========================================================
    # TARGET CONFIGURATION
    # ==========================================================

    def configure_target(self):
        print("\n========== CONFIGURE TARGET ==========")

        print(
            "[!] XSS-PG only supports authorized localhost testing."
        )

        print("[!] Examples:")
        print("    http://127.0.0.1:4280")
        print("    http://localhost:8081")
        print("==================================")

        target = input(
            "\nEnter target URL: "
        ).strip()

        if not target:
            print("[!] Target URL cannot be empty.")
            return

        if "://" not in target:
            print("[!] Please include http:// or https://.")
            return

        try:
            parsed = urlparse(target)

            allowed_hosts = {
                "localhost",
                "127.0.0.1",
                "::1",
            }

            hostname = parsed.hostname

            if parsed.scheme not in ("http", "https"):
                print("[!] Only HTTP and HTTPS are supported.")
                return

            if hostname not in allowed_hosts:
                print("[!] Target rejected.")
                print("[!] Only localhost targets are permitted.")
                return

            if parsed.username or parsed.password:
                print(
                    "[!] URLs containing embedded credentials "
                    "are not allowed."
                )
                return

            if parsed.query or parsed.fragment:
                print("[!] Enter the base target URL only.")
                print(
                    "[!] Configure the testing page separately."
                )
                return

            self.target = target.rstrip("/")

            # Reset testing page configuration when target changes.
            self.testing_config = None

            print("\n[+] Target configured successfully.")
            print(f"[+] Target: {self.target}")

        except Exception as error:
            print(f"[!] Invalid target URL: {error}")

    # ==========================================================
    # TESTING PAGE & INPUT CONFIGURATION
    # ==========================================================

    def configure_testing_page(self):
        print("\n========== CONFIGURE TESTING PAGE ==========")

        if not self.target:
            print(
                "[!] Please configure a target first using option [1]."
            )
            return

        print(f"[*] Configured target: {self.target}")

        print("\nEnter the testing page path.")
        print("Example: /vulnerabilities/xss_r/")

        page_path = input(
            "\nTesting page path: "
        ).strip()

        if not page_path:
            print("[!] Testing page path cannot be empty.")
            return

        if not page_path.startswith("/") or page_path.startswith("//"):
            print("[!] Page path must begin with a single '/'.")
            return

        if "://" in page_path or "\\" in page_path:
            print("[!] Enter a valid page path, not a full URL.")
            return

        parsed_path = urlparse(page_path)

        if parsed_path.scheme or parsed_path.netloc:
            print("[!] Invalid testing page path.")
            return

        print("\nEnter the input selector used by the testing page.")
        print("Example: input[name='name']")
        print("Example: textarea[name='message']")

        input_selector = input(
            "\nInput selector: "
        ).strip()

        if not input_selector:
            print("[!] Input selector cannot be empty.")
            return

        self.testing_config = {
            "page_path": page_path,
            "input_selector": input_selector,
        }

        print("\n[+] Testing page configured successfully.")

        print(f"[+] Target: {self.target}")
        print(f"[+] Page path: {page_path}")
        print(f"[+] Input selector: {input_selector}")

    # ==========================================================
    # XSS CATEGORY SELECTION
    # ==========================================================

    def generate_payload_menu(self):
        """
        Opens the XSS category selection directly.
        """

        self.display_payload_catalogue()

    # ==========================================================
    # HARMLESS MARKER GENERATOR
    # ==========================================================

    def generate_harmless_marker(self):
        print(
            "\n========== HARMLESS MARKER GENERATOR =========="
        )

        try:
            variants = list_marker_variants()

            if not variants:
                print("[!] No marker variants available.")
                return

            print("\nAvailable marker variants:")

            for index, variant in enumerate(
                variants,
                start=1,
            ):
                print(f"[{index}] {variant}")

            print("[Q] Back")

            choice = input(
                "\nSelect a marker variant: "
            ).strip().lower()

            if choice == "q":
                return

            if not choice.isdigit():
                print("[!] Invalid selection.")
                return

            index = int(choice)

            if index < 1 or index > len(variants):
                print("[!] Selection out of range.")
                return

            selected_variant = variants[index - 1]

            try:
                profile = MarkerProfile(selected_variant)

            except (ValueError, TypeError):
                profile = selected_variant

            marker = generate_marker(profile)

            print("\n========== GENERATED MARKER ==========")

            print(f"Variant: {selected_variant}")
            print(f"Marker: {marker}")

            print("\n[*] This marker contains harmless text.")
            print("[*] It is intended for reflection observation.")
            print("[*] It does not execute JavaScript.")

        except Exception as error:
            print(f"\n[!] Marker generation error: {error}")

    # ==========================================================
    # XSS-PG CATEGORY SELECTION
    # ==========================================================

    def display_payload_catalogue(self):
        while True:
            print(
                "\n========== SELECT XSS-PG CATEGORY =========="
            )

            if not PAYLOAD_CATALOG:
                print("[!] Catalogue is empty.")
                return

            entries = list(PAYLOAD_CATALOG.keys())

            for index, entry_name in enumerate(
                entries,
                start=1,
            ):
                print(f"[{index}] {entry_name}")

            print("\n[A] Select All")
            print("[Q] Back")

            print("=========================================")

            choice = input(
                "\nSelect an option: "
            ).strip().lower()

            if choice == "q":
                return

            elif choice == "a":
                selected_entries = entries.copy()

                print(
                    f"\n[+] All {len(selected_entries)} "
                    "categories selected."
                )

                result = self.display_selected_categories(
                    selected_entries
                )

                if result == "main_menu":
                    return

            elif choice.isdigit():
                index = int(choice)

                if index < 1 or index > len(entries):
                    print("[!] Selection out of range.")
                    continue

                selected_entry = entries[index - 1]

                selected_entries = [selected_entry]

                print(
                    f"\n[+] Selected category: {selected_entry}"
                )

                result = self.display_selected_categories(
                    selected_entries
                )

                if result == "main_menu":
                    return

            else:
                print("[!] Invalid selection.")

    # ==========================================================
    # SELECTED XSS-PG CATEGORY INFORMATION
    # ==========================================================

    def display_selected_categories(self, selected_entries):
        print("\n" + "=" * 55)
        print("          SELECTED XSS-PG CATEGORY INFORMATION")
        print("=" * 55)

        for entry_name in selected_entries:
            metadata = get_payload_metadata(entry_name)

            print("\n")

            print(f"Name      : {entry_name}")

            print(
                f"Technique : "
                f"{metadata.get('technique', 'N/A')}"
            )

            print(
                f"Context   : "
                f"{metadata.get('context', 'N/A')}"
            )

            # Determine whether the entry has a payload value.
            entry_type = (
                "Payload Example"
                if PAYLOAD_CATALOG[entry_name].get("value") is not None
                else "Reference"
            )

            print(f"Type      : {entry_type}")

            print("\nDescription:")

            print(
                metadata.get(
                    "description",
                    "No description available.",
                )
            )

            print("\nPurpose:")

            print(
                metadata.get(
                    "purpose",
                    "No purpose information available.",
                )
            )

        print("\n" + "=" * 55)

        print("\n[1] Run Safe Demonstration")
        print("[2] Run Automated Assessment")
        print("[B] Back to Select XSS-PG Category")
        print("[Q] Back to Main Menu")

        while True:
            choice = input(
                "\nSelect an option: "
            ).strip().lower()

            if choice == "1":

                for entry_name in selected_entries:
                    self.run_safe_demonstration(entry_name)

                return

            elif choice == "2":

                print("\nSelected categories:")

                for entry_name in selected_entries:
                    print(f" - {entry_name}")

                print(
                    "\n[!] Category-specific assessment "
                    "checks are not yet implemented for all entries."
                )

                print(
                    "[!] The existing assessment engine currently "
                    "runs harmless reflection marker tests."
                )

                confirm = input(
                    "\nContinue with the existing marker assessment? "
                    "(yes/no): "
                ).strip().lower()

                if confirm == "yes":
                    self.run_assessment()

                else:
                    print("\n[*] Assessment not started.")

                return "main_menu"

            elif choice == "b":
                return

            elif choice == "q":
                # Return to the main menu without terminating XSS-PG.
                 return "main_menu"

            else:
                print(
                    "[!] Invalid option. Please select 1, 2, B or Q."
                )

    # ==========================================================
    # SAFE DEMONSTRATION
    # ==========================================================

    def run_safe_demonstration(self, entry_name):
        print("\n========== SAFE DEMONSTRATION ==========")

        try:
            metadata = get_payload_metadata(entry_name)

            print(f"\nCatalogue Entry: {entry_name}")

            print(
                f"Technique: {metadata.get('technique', 'N/A')}"
            )

            print(
                f"Context: {metadata.get('context', 'N/A')}"
            )

            print("\nPurpose:")

            print(
                metadata.get(
                    "purpose",
                    "No purpose available.",
                )
            )

            print("\nDemonstration:")
            print("------------------------------------------")
            print("[*] XSS-PG demonstration mode.")
            print("[*] No payload is sent to the target.")
            print("[*] No JavaScript is executed.")
            print("[*] No browser input is submitted.")
            print("------------------------------------------")

            print(
                "\n[*] This demonstration explains the selected"
            )

            print(
                "[*] technique and its possible security impact."
            )

            print("\n[+] Demonstration completed.")

        except Exception as error:
            print(f"\n[!] Demonstration error: {error}")

    # ==========================================================
    # AUTOMATED ASSESSMENT
    # ==========================================================

    def run_assessment(self):
        print(
            "\n========== AUTOMATED XSS ASSESSMENT =========="
        )

        if not self.target:
            print("[!] Please configure a target first.")
            return

        if not self.testing_config:
            print(
                "[!] Please configure the testing page "
                "and input first."
            )
            return

        print(f"\nTarget: {self.target}")

        print(
            f"Testing Page: "
            f"{self.testing_config['page_path']}"
        )

        print(
            f"Input Selector: "
            f"{self.testing_config['input_selector']}"
        )

        print("\nAssessment uses harmless text markers only.")
        print("No executable payloads are submitted.")

        authorization = input(
            "\nConfirm you are authorized to test "
            "this target (yes/no): "
        ).strip().lower()

        if authorization != "yes":
            print("\n[!] Authorization not confirmed.")
            print("[!] Assessment cancelled.")
            return

        manager = None

        try:
            print("\n[*] Initializing assessment manager...")

            manager = AssessmentManager(
                target=self.target,
                test_cases=self.test_cases,
                testing_config=self.testing_config,
            )

            print("[+] Assessment manager initialized.")

            # Configure authentication and assessment mode once.
            configured = manager.configure_assessment()

            if not configured:
                print(
                    "\n[!] Assessment configuration cancelled."
                )
                return

            # Run all test cases using one browser session.
            print(
                "\n========== STARTING ASSESSMENT =========="
            )

            results = manager.run_assessments(
                self.test_cases
            )

            self.results = results

            print(
                "\n========== ASSESSMENT SUMMARY =========="
            )

            print(
                f"Total test cases: {len(self.test_cases)}"
            )

            print(
                f"Results returned: {len(results)}"
            )

            print("\n[+] Assessment process completed.")
            print("[+] Results have been recorded.")

            # Display assessment results immediately
            self.view_results()

            print("\n" + "=" * 55)

            input(
                "\nPress Enter to return to Main Menu..."
            )

        except KeyboardInterrupt:
            print("\n[!] Assessment interrupted by user.")

        except Exception as error:
            print(f"\n[!] Assessment error: {error}")

        finally:
            # Clear credentials when the assessment ends.
            if manager is not None:
                try:
                    manager.clear_credentials()
                except Exception:
                    pass

    # ==========================================================
    # VIEW RESULTS
    # ==========================================================

    def view_results(self):
        print("\n========== ASSESSMENT RESULTS ==========")

        try:
            results = load_results()

            if not results:
                print("\n[*] No assessment results available.")
                return

            valid_statuses = {
                "Completed",
                "Failed",
                "Cancelled",
            }

            for index, result in enumerate(
                results,
                start=1,
            ):
                print("\n" + "-" * 55)

                print(f"Result {index}")

                target = result.get("target", "N/A")
                test_case = result.get("test_case", "N/A")

                assessment_mode = result.get(
                    "assessment_mode",
                    "N/A",
                )

                status = result.get("status", "N/A")
                details = result.get("details", "")

                # Handle legacy result records.
                if isinstance(target, dict):
                    legacy_test = target

                    target = "Not recorded (legacy record)"

                    test_case = legacy_test.get(
                        "name",
                        "Unknown legacy test",
                    )

                    if result.get("test_case") in valid_statuses:
                        status = result.get("test_case")

                        if not details:
                            details = result.get("status", "")

                print(f"Target          : {target}")
                print(f"Test Case       : {test_case}")
                print(f"Assessment Mode : {assessment_mode}")
                print(f"Status          : {status}")

                if details:
                    print(f"Details         : {details}")

                timestamp = result.get("timestamp")

                if timestamp:
                    print(f"Timestamp       : {timestamp}")

            print("\n[+] Results displayed successfully.")

        except FileNotFoundError:
            print("\n[*] No result log file found.")

        except Exception as error:
            print(
                f"\n[!] Error displaying results: {error}"
            )

    # ==========================================================
    # SECURITY REPORT
    # ==========================================================

    def generate_report(self):
        print(
            "\n========== GENERATE SECURITY REPORT =========="
        )

        if not self.target:
            print(
                "[!] Configure a target before generating a report."
            )
            return

        try:
            print(
                f"\n[*] Generating report for: {self.target}"
            )

            report_path = generate_security_report(
                self.target
            )

            if report_path:
                print(
                    "\n[+] Security report generated successfully."
                )

                print(
                    f"[+] Report location: {report_path}"
                )

            else:
                print(
                    "\n[!] Report generation returned no file path."
                )

        except Exception as error:
            print(
                f"\n[!] Report generation error: {error}"
            )


# ==============================================================
# PROGRAM ENTRY POINT
# ==============================================================

def main():
    try:
        cli = XSSPGCLI()
        cli.run()

    except KeyboardInterrupt:
        print("\n\n[!] Program interrupted.")

    except Exception as error:
        print(
            f"\n[!] Unexpected program error: {error}"
        )


if __name__ == "__main__":
    main()
