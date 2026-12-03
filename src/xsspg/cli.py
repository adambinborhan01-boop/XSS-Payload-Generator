"""
cli.py - Command-line entry point for XSS-PG

Provides:
- Local target configuration
- Testing page and input configuration
- Nine XSS educational categories
- Forty-five educational technique variants
- Educational payload reference viewing
- Safe demonstrations
- Single variant assessment
- Category assessment
- Full assessment
- Assessment result viewing
- Security report generation

Security:
- Only authorised localhost targets are supported.
- Automated assessments use harmless text markers.
- Executable JavaScript is not submitted or executed.
- Reflection alone does not confirm XSS.
"""

from urllib.parse import urlparse, urlsplit, unquote

from .payloads import (
    get_categories,
    get_variants,
    get_variant,
    get_generator_information,
)

from .report_manager import generate_security_report
from .assessment_manager import AssessmentManager
from .results_log import load_results
from .markers import ALLOWED_MARKERS


class XSSPGCLI:
    """Main command-line interface for XSS-PG."""

    def __init__(self):
        self.target = None
        self.testing_config = None
        self.results = []

        self.test_cases = [
            {
                "name": "Basic Reflection Marker",
                "value": "XSSPG_REFLECT_TEST_001",
            },
            {
                "name": "Uppercase Reflection Marker",
                "value": "XSSPG_REFLECT_TEST_UPPER",
            },
            {
                "name": "Numeric Reflection Marker",
                "value": "XSSPG_REFLECT_TEST_12345",
            },
            {
                "name": "Special Character Reflection Marker",
                "value": "XSSPG_REFLECT_TEST_<>&",
            },
        ]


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
        print("\n" + "=" * 55)
        print("XSS-PG MAIN MENU".center(55))
        print("=" * 55)
        print("[1] Configure Target")
        print("[2] Configure Testing Page & Input")
        print("[3] Select XSS-PG Category & Run Assessment")
        print("[4] View Assessment Results")
        print("[5] Generate Security Report")
        print("[Q] Quit")
        print("=" * 55)

    def run(self):
        """Start the main CLI loop."""

        self.display_banner()

        while True:
            self.display_menu()

            try:
                choice = input(
                    "\nSelect an option: "
                ).strip().lower()

            except (EOFError, KeyboardInterrupt):
                print("\n\nExiting XSS-PG...")
                break

            if choice == "1":
                self.configure_target()

            elif choice == "2":
                self.configure_testing_page()

            elif choice == "3":
                self.assessment_menu()

            elif choice == "4":
                self.view_results()

            elif choice == "5":
                self.generate_report()

            elif choice == "q":
                print("\nThank you for using XSS-PG.")
                print("Exiting program...")
                break

            else:
                print("\n[!] Invalid option. Please try again.")


    def configure_target(self):
        print("\n" + "=" * 55)
        print("CONFIGURE TARGET".center(55))
        print("=" * 55)
        print("[!] XSS-PG only supports authorized localhost testing.")
        print("[!] Examples:")
        print("    http://127.0.0.1:<port>")
        print("    http://localhost:<port>")
        print("    http://[::1]:<port>")
        print("-" * 55)

        target_url = input(
            "\nEnter target URL: "
        ).strip()

        if not target_url:
            print("[!] Target URL cannot be empty.")
            return

        try:
            parsed = urlparse(target_url)

            allowed_hosts = {
                "localhost",
                "127.0.0.1",
                "::1",
            }

            hostname = (parsed.hostname or "").lower()

            if parsed.scheme.lower() not in ("http", "https"):
                print("[!] Only HTTP and HTTPS URLs are allowed.")
                return

            if hostname not in allowed_hosts:
                print(
                    "[!] Security restriction: "
                    "Only localhost targets are allowed."
                )
                return

            if parsed.username or parsed.password:
                print("[!] URLs containing credentials are not allowed.")
                return

            if parsed.query or parsed.fragment:
                print(
                    "[!] Enter the base target URL "
                    "without query or fragment."
                )
                return

            if parsed.path not in ("", "/"):
                print("[!] Enter only the base target URL.")
                print("    Configure the testing page separately.")
                return

            port = parsed.port

            if port is not None and not 1 <= port <= 65535:
                print("[!] Invalid target port.")
                return

            self.target = target_url.rstrip("/")
            self.testing_config = None

            print("\n[+] Target configured successfully.")
            print(f"Target: {self.target}")
            print("[+] Localhost restriction passed.")

        except ValueError:
            print("[!] Invalid target URL or port.")


    def configure_testing_page(self):
        """Configure the relative testing page and input selector."""

        print("\n" + "=" * 55)
        print("CONFIGURE TESTING PAGE & INPUT".center(55))
        print("=" * 55)

        if not self.target:
            print("[!] Please configure a target first.")
            print("-" * 55)
            return

        print("[!] Testing page path IMPORTANT RULES:")
        print("    - Use a relative page path only.")
        print("    - Page path must start with '/'.")
        print("    - External URLs are not permitted.")
        print("    - Path traversal is not permitted.")
        print("    - Backslashes and invalid characters are not permitted.")

        print("\n[!] Example:")
        print("    /feedback/submit/")
        print("    /vulnerabilities/xss_r/")

        print("-" * 55)

        page_path = input(
            "\nEnter testing page path: "
        ).strip()

        if not page_path:
            print("[!] Testing page path cannot be empty.")
            return

        try:
            parts = urlsplit(page_path)

            if (
                not page_path.startswith("/")
                or page_path.startswith("//")
                or parts.scheme
                or parts.netloc
                or "\\" in page_path
            ):
                print("[!] Enter a valid relative page path.")
                return

            decoded_path = unquote(parts.path)

            if "\x00" in decoded_path or "\\" in decoded_path:
                print("[!] Invalid characters in testing page path.")
                return

            if any(
                segment in {".", ".."}
                for segment in decoded_path.split("/")
            ):
                print("[!] Path traversal is not permitted.")
                return

            if any(ord(character) < 32 for character in page_path):
                print("[!] Control characters are not allowed.")
                return

        except ValueError:
            print("[!] Invalid testing page path.")
            return

        print("\n" + "-" * 55)
        print("\n[+] Testing page path accepted.")

        print("\n[!] How to identify an input CSS selector:")
        print("    1. Open the testing page and press F12.")
        print("    2. Select the 'Elements' tab.")
        print("    3. Click the element selection tool.")
        print("    4. Click the input field to be tested.")
        print("    5. Identify its unique ID or name attribute.")

        print("\n[!] input CSS selector IMPORTANT RULES:")
        print("    - Prefer unique ID selectors (e.g. #username).")
        print("    - Use name selectors if no ID is available.")
        print("    - Avoid selectors matching multiple elements.")
        print("    - Do not select Submit buttons.")

        print("\n[!] Examples:")
        print("    input[name='name']")
        print("    input[type='text']")
        print("    textarea[name='comment']")

        print("-" * 55)

        input_selector = input(
            "\nEnter input CSS selector: "
        ).strip()

        if not input_selector:
            print("[!] Input selector cannot be empty.")
            return

        self.testing_config = {
            "page_path": page_path,
            "input_selector": input_selector,
        }

        print("\n" + "=" * 55)
        print("TESTING CONFIGURATION SAVED".center(55))
        print("=" * 55)

        print(f"Target      : {self.target}")
        print(f"Page path   : {page_path}")
        print(f"Input       : {input_selector}")

        if parts.query:
            print("[+] Query string detected and preserved.")

        if parts.fragment:
            print("[+] Browser fragment detected and preserved.")

        print("-" * 55)


    def assessment_menu(self):
        """Allow the user to select an assessment scope."""

        information = get_generator_information()

        while True:
            print("\n" + "=" * 55)
            print("SELECT XSS-PG CATEGORY & RUN ASSESSMENT".center(55))
            print("=" * 55)

            print("[1] Variant Assessment (Assess one selected XSS variant)")
            print("[2] Category Assessment (Assess all variants in one selected category)")
            print("[3] Full Assessment (Assess all variants across all 9 categories)")
            print("\n[B] Back to Main Menu")
            print("-" * 55)

            choice = input(
                "\nSelect an option: "
            ).strip().lower()

            if choice == "1":
                result = self.browse_assessment_categories("single")

                if result == "main_menu":
                    return

            elif choice == "2":
                result = self.browse_assessment_categories("category")

                if result == "main_menu":
                    return

            elif choice == "3":
                self.run_full_assessment()
                return

            elif choice == "b":
                return

            else:
                print("[!] Invalid option.")


    def browse_assessment_categories(self, assessment_type):
        """
        Browse categories using Windows keyboard arrow keys.

        LEFT ARROW  = Previous category
        RIGHT ARROW = Next category
        ENTER       = Confirm variant number
        B           = Back
        A           = Assess all variants (category assessment only)
        """

        import msvcrt

        categories = get_categories()

        if not categories:
            print("[!] No categories available.")
            return

        current_index = 0

        while True:
            category = categories[current_index]

            category_id = category.get("category_id")
            category_name = category.get(
                "category_name",
                category.get("category", "Unknown Category"),
            )

            variants = get_variants(category_id)

            if assessment_type == "single":
                heading = "VARIANT ASSESSMENT"
            else:
                heading = "CATEGORY ASSESSMENT"

            print("\n" + "=" * 55)
            print(heading.center(55))
            print("=" * 55)

            print(
                f"{category_id} - {category_name} "
                f"(Category {current_index + 1} of {len(categories)})"
            )

            print()

            for index, variant in enumerate(variants, start=1):
                print(
                    f"[{index}] "
                    f"{variant.get('variant_id', 'N/A')} - "
                    f"{variant.get('name', 'Unknown Variant')}"
                )

            print("\n[←] Previous Category")
            print("[→] Next Category")

            if assessment_type == "category":
                print(f"[A] Assess All {len(variants)} Variants")

            print("[B] Back to Select XSS-PG Category & Run Assessment")
            print("-" * 55)

            print("\nUse LEFT / RIGHT arrow keys to browse categories.")
            print("Enter a variant number and press ENTER to select.")
            print("Press B to go back.")

            # Keyboard input
            choice = ""

            print("\nSelect an option: ", end="", flush=True)

            while True:
                key = msvcrt.getch()

                # LEFT / RIGHT arrow keys
                if key in (b"\x00", b"\xe0"):
                    arrow = msvcrt.getch()

                    if arrow == b"K":
                        choice = "left"
                        break

                    elif arrow == b"M":
                        choice = "right"
                        break

                # ENTER
                elif key == b"\r":
                    if choice:
                        print()
                        break

                # BACKSPACE
                elif key == b"\x08":
                    if choice:
                        choice = choice[:-1]
                        print("\b \b", end="", flush=True)

                else:
                    character = key.decode(
                        "utf-8",
                        errors="ignore",
                    ).lower()

                    # Back to previous menu
                    if character == "b":
                        choice = "b"
                        print("b")
                        break

                    # Assess all variants
                    elif (
                        character == "a"
                        and assessment_type == "category"
                    ):
                        choice = "a"
                        print("a")
                        break

                    # Variant number
                    elif character.isdigit():
                        choice += character
                        print(character, end="", flush=True)

            # Category navigation
            if choice == "left":
                current_index = (
                    current_index - 1
                ) % len(categories)

            elif choice == "right":
                current_index = (
                    current_index + 1
                ) % len(categories)

            # Back to previous menu
            elif choice == "b":
                return

            # Run category assessment
            elif choice == "a" and assessment_type == "category":
                self.run_category_assessment(
                    category_id,
                    category_name,
                    variants,
                )

                return "main_menu"

            # Select individual variant
            elif choice.isdigit():
                variant_index = int(choice) - 1

                if 0 <= variant_index < len(variants):
                    selected_variant = variants[variant_index]

                    if assessment_type == "single":
                        result = self.run_assessment(
                            category_id,
                            selected_variant,
                        )

                        if result == "main_menu":
                            return "main_menu"

                    else:
                        print(
                            "\n[!] Individual variant selection "
                            "is only available in Variant Assessment."
                        )

                else:
                    print("\n[!] Invalid variant number.")

            else:
                print("\n[!] Invalid selection.")

    def run_category_assessment(
        self,
        category_id,
        category_name,
        variants,
    ):
        """Assess all variants in one selected category."""

        print("\n" + "=" * 55)
        print("CATEGORY ASSESSMENT".center(55))
        print("=" * 55)

        print(
            f"\nSelected Category : "
            f"{category_id} - {category_name}"
        )
        print(f"Total Variants    : {len(variants)}")

        print("\nVariants Included:\n")

        for index, variant in enumerate(variants, start=1):
            print(
                f"[{index}] {variant.get('variant_id')} - "
                f"{variant.get('name')}"
            )

        print("\nAssessment Method:")
        print("Safe Marker Observation")

        confirmation = input(
            "\nAssess all variants in this category? (yes/no): "
        ).strip().lower()

        if confirmation != "yes":
            print("[!] Category assessment cancelled.")
            return

        self.run_multiple_assessments(
            variants,
            category_id=category_id,
        )

    def run_full_assessment(self):
        """Assess all categories and their variants."""

        categories = get_categories()

        if not categories:
            print("[!] No categories available.")
            return

        print("\n" + "=" * 55)
        print("FULL ASSESSMENT".center(55))
        print("=" * 55)

        for category in categories:
            category_id = category.get("category_id")
            category_name = category.get(
                "category_name",
                category.get("category", "Unknown Category"),
            )

            variants = get_variants(category_id)
            total_variants += len(variants)

            print(
                f"\n{category_id} - {category_name} "
                f"({len(variants)} Variants)"
            )

            for variant in variants:
                print(
                    f"    {variant.get('variant_id')} - "
                    f"{variant.get('name')}"
                )

        print(f"\nTotal Categories : {len(categories)}")
        print(f"Total Variants   : {total_variants}")
        print("\n--------------------------------------------------")

        print("\nAssessment Method:")
        print("Safe Marker Observation")

        print("\nSecurity Notice:")
        print("- Only approved harmless markers will be used.")
        print("- No executable JavaScript will be submitted.")
        print("- No JavaScript will be executed.")
        print("- Results do not automatically confirm XSS.")

        confirmation = input(
            "\nStart Full Assessment? (yes/no): "
        ).strip().lower()

        if confirmation != "yes":
            print("[!] Full assessment cancelled.")
            return

        all_test_cases = []

        for category in categories:
            category_id = category.get("category_id")
            variants = get_variants(category_id)

            for variant in variants:
                all_test_cases.append(
                    (category_id, variant)
                )

        self.run_multiple_assessments(
            all_test_cases,
            full_assessment=True,
        )


    def run_multiple_assessments(
        self,
        variants,
        category_id=None,
        full_assessment=False,
    ):
        """Run multiple variants through one manager call."""

        print("\n" + "=" * 55)
        print("AUTOMATED XSS ASSESSMENT".center(55))
        print("=" * 55)

        if not self.target:
            print("[!] Please configure a target first.")
            return

        if not self.testing_config:
            print(
                "[!] Please configure the testing page "
                "and input first."
            )
            return

        test_cases = []

        for item in variants:

            if full_assessment:
                current_category_id, metadata = item
            else:
                current_category_id = category_id
                metadata = item

            variant_id = metadata.get("variant_id")
            variant_name = metadata.get(
                "name",
                "Unknown Variant",
            )
            marker = metadata.get("safe_demo_marker")

            if (
                not isinstance(marker, str)
                or marker not in ALLOWED_MARKERS
            ):
                print(
                    f"[!] Skipping {variant_id}: "
                    "marker is missing or not approved."
                )
                continue

            test_cases.append({
                "name": (
                    f"[{current_category_id}]"
                    f"[{variant_id}] {variant_name}"
                ),
                "value": marker,
            })

        if not test_cases:
            print("[!] No valid assessment test cases found.")
            return

        print("\nAssessment Summary:")
        print(f"Target          : {self.target}")
        print(
            f"Testing Page    : "
            f"{self.testing_config['page_path']}"
        )
        print(
            f"Input Selector  : "
            f"{self.testing_config['input_selector']}"
        )
        print(f"Total Test Cases: {len(test_cases)}")

        print("\nAssessment Safety Notice:")
        print("- Only authorised localhost targets are supported.")
        print("- Only approved harmless text markers are used.")
        print("- No executable JavaScript is submitted or executed.")
        print("- Reflection alone does not confirm XSS.")

        confirmation = input(
            "\nDo you have permission to assess this target? (yes/no): "
        ).strip().lower()

        if confirmation != "yes":
            print("[!] Assessment cancelled.")
            return

        run_confirmation = input(
            f"Run all {len(test_cases)} assessment cases? (yes/no): "
        ).strip().lower()

        if run_confirmation != "yes":
            print("[!] Assessment cancelled.")
            return

        manager = None

        try:
            print("\n[+] Preparing assessment session...")

            manager = AssessmentManager(
                target=self.target,
                test_cases=test_cases,
                testing_config=self.testing_config,
            )

            configuration_success = manager.configure_assessment()

            if not configuration_success:
                print(
                    "[!] Assessment configuration was "
                    "cancelled or failed."
                )
                return

            print(
                f"\n[+] Starting assessment for "
                f"{len(test_cases)} test cases..."
            )

            results = manager.run_assessments(test_cases)

            self.results = results or []

            # Display completion summary.
            print("\n" + "=" * 60)
            print("             ASSESSMENT COMPLETED")
            print("=" * 60)

            print(f"\nTarget               : {self.target}")
            print(f"Test Cases Submitted : {len(test_cases)}")
            print(f"Results Returned     : {len(self.results)}")

            print("\n[+] Assessment process completed.")
            print("[+] Check the saved assessment logs below.")

            print(
                "\n[!] These results represent safe marker observations, "
                "not confirmed XSS vulnerabilities."
            )

            # Automatically display saved assessment logs
            self.view_results()

            input("\nPress Enter to return to Main Menu...")

            return "main_menu"

        except KeyboardInterrupt:
            print("\n[!] Assessment interrupted by the user.")

        except Exception as error:
            print(f"\n[!] Assessment failed: {error}")

        finally:
            print("\nAssessment session ended.")


    def display_category_variants(self, category_id):
        """Display all variants belonging to one category."""

        try:
            variants = get_variants(category_id)

            if not variants:
                print("[!] No variants found for this category.")
                return

            while True:
                print(f"\n========== {category_id} VARIANTS ==========")

                for index, variant in enumerate(variants, start=1):
                    print(
                        f"[{index}] "
                        f"{variant.get('variant_id', 'N/A')} - "
                        f"{variant.get('name', 'Unknown Variant')}"
                    )

                print("[B] Back to Categories")
                print("[Q] Back to Assessment Menu")
                print("--------------------------------------------")

                choice = input(
                    "\nSelect a variant: "
                ).strip().lower()

                if choice == "b":
                    return

                if choice == "q":
                    return "main_menu"

                if not choice.isdigit():
                    print("[!] Invalid selection.")
                    continue

                variant_index = int(choice) - 1

                if not 0 <= variant_index < len(variants):
                    print("[!] Invalid variant number.")
                    continue

                selected_variant = variants[variant_index]
                variant_id = selected_variant.get("variant_id")

                if not variant_id:
                    print("[!] Variant ID is missing.")
                    continue

                result = self.display_selected_variant(
                    category_id,
                    variant_id,
                )

                if result == "main_menu":
                    return "main_menu"

        except Exception as error:
            print(f"\n[!] Unable to display variants: {error}")


    def display_selected_variant(self, category_id, variant_id):
        """Display information and available actions for a variant."""

        metadata = get_variant(category_id, variant_id)

        if not metadata:
            print("[!] Variant information not found.")
            return

        while True:
            print("\n" + "=" * 55)
            print("SELECTED XSS-PG VARIANT INFORMATION".center(55))
            print("=" * 55)

            print(f"Category ID      : {category_id}")
            print(f"Variant ID       : {metadata.get('variant_id', 'N/A')}")
            print(f"Name             : {metadata.get('name', 'N/A')}")
            print(f"Technique        : {metadata.get('technique', 'N/A')}")
            print(f"Context          : {metadata.get('context', 'N/A')}")
            print(f"Type             : {metadata.get('type', 'N/A')}")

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

            print("\nAssessment Method:")
            print(
                metadata.get(
                    "assessment_method",
                    "Manual review may be required.",
                )
            )

            print("\nExecution Note:")
            print(
                metadata.get(
                    "execution_note",
                    "Educational reference only.",
                )
            )

            print("\n" + "=" * 55)
            print("VARIANT MENU".center(55))
            print("=" * 55)
            print("[1] Run Safe Demonstration")
            print("[2] Run Automated Assessment")
            print("[B] Back to Select Variant")
            print("[Q] Back to Main Menu")
            print("--------------------------------------------")

            choice = input(
                "\nSelect an option: "
            ).strip().lower()

            if choice == "1":
                self.run_safe_demonstration(metadata)

            elif choice == "2":
                result = self.run_assessment(category_id, metadata)

                if result == "main_menu":
                    return "main_menu"

            elif choice == "b":
                return

            elif choice == "q":
                return "main_menu"

            else:
                print("[!] Invalid option.")


    def run_safe_demonstration(self, metadata):
        """Show a safe explanation of the selected technique."""

        print("\n========== SAFE DEMONSTRATION ==========")

        print(
            f"Selected Variant : "
            f"{metadata.get('variant_id', 'N/A')}"
        )
        print(
            f"Technique        : "
            f"{metadata.get('technique', 'N/A')}"
        )
        print(
            f"Context          : "
            f"{metadata.get('context', 'N/A')}"
        )

        print("\nDemonstration Information:")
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

        marker = metadata.get("safe_demo_marker")

        if marker:
            print("\nHarmless Demonstration Marker:")
            print(marker)
        else:
            print(
                "\n[!] No harmless marker is configured "
                "for this variant."
            )

        print("\n[+] Safe demonstration completed.")

        print("\nSecurity Information:")
        print("- No executable JavaScript was generated.")
        print("- No browser input was submitted.")
        print("- No JavaScript was executed.")
        print("- No target data was accessed or extracted.")

        print("=" * 55)


    def run_assessment(self, category_id, metadata):
        """Run an assessment for one selected variant."""

        print("\n" + "=" * 55)
        print(" SELECTED XSS-PG VARIANT INFORMATION".center(55))
        print("=" * 55)

        if not self.target:
            print("[!] Please configure a target first.")
            return

        if not self.testing_config:
            print(
                "[!] Please configure the testing page "
                "and input first."
            )
            return

        variant_id = metadata.get("variant_id")
        variant_name = metadata.get("name", "Unknown Variant")
        marker = metadata.get("safe_demo_marker")

        if not variant_id:
            print("[!] Selected variant ID is missing.")
            return

        if (
            not isinstance(marker, str)
            or marker not in ALLOWED_MARKERS
        ):
            print(
                "[-] This variant does not have an approved "
                "harmless assessment marker."
            )
            print(
                "[!] Check the safe_demo_marker value "
                "in its category module and markers.py."
            )
            return

        selected_test_case = {
            "name": f"[{category_id}][{variant_id}] {variant_name}",
            "value": marker,
        }


        category_name = metadata.get("category_name", category_id)
        assessment_method = metadata.get(
            "assessment_method",
            "Manual review",
        )

        print("\n[ VARIANT INFORMATION ]")
        print("-" * 55)
        print(f"{'Category':<19}: {category_id}")
        print(f"{'Variant':<19}: {variant_id}")
        print(f"{'Variant Name':<19}: {variant_name}")
        print(f"{'Assessment Method':<19}: {assessment_method}")
        print(f"{'Testing Marker':<19}: {marker}")

        print("\n[ TARGET CONFIGURATION ]")
        print("-" * 55)
        print(f"{'Target URL':<19}: {self.target}")
        print(
            f"{'Testing Page':<19}: "
            f"{self.testing_config['page_path']}"
        )
        print(
            f"{'Input Selector':<19}: "
            f"{self.testing_config['input_selector']}"
        )

        print("\n[ ASSESSMENT SAFETY ]")
        print("-" * 55)
        print("- Only authorised localhost targets are supported.")
        print("- Only the selected variant will be assessed.")
        print("- Only approved harmless text markers are used.")
        print("- Executable JavaScript is not submitted or executed.")
        print("- Reflection alone does not confirm XSS.")

        confirmation = input(
            "\nDo you have permission to assess this target? (yes/no): "
        ).strip().lower()

        if confirmation != "yes":
            print("[!] Assessment cancelled.")
            return

        run_confirmation = input(
            f"Run assessment for {variant_id} only? (yes/no): "
        ).strip().lower()

        if run_confirmation != "yes":
            print("[!] Assessment cancelled.")
            return
        
        manager = None

        try:
            manager = AssessmentManager(
                target=self.target,
                test_cases=[selected_test_case],
                testing_config=self.testing_config,
            )

            configuration_success = manager.configure_assessment()

            if not configuration_success:
                print(
                    "[!] Assessment configuration was "
                    "cancelled or failed."
                )
                return

            print(
                f"\n[+] Starting assessment for "
                f"{category_id} / {variant_id}..."
            )

            results = manager.run_assessments(
                [selected_test_case]
            )

            self.results = results or []

            print("\n" + "=" * 55)
            print("             ASSESSMENT COMPLETED")
            print("=" * 55)

            print(f"\nTarget          : {self.target}")
            print(f"Variant         : {variant_id}")
            print(f"Results Returned: {len(self.results)}")

            print("\n[+] Assessment process completed.")

            print(
                "\n[!] A reflected marker alone does not prove XSS."
            )

            # Automatically display saved assessment logs
            self.view_results()

            input("\nPress Enter to return to Main Menu...")

            return "main_menu"

        except KeyboardInterrupt:
            print("\n[!] Assessment interrupted by the user.")

        except Exception as error:
            print(f"\n[!] Assessment failed: {error}")

        finally:
            print("\nAssessment session ended.")


    def view_results(self):
        """Display previously saved assessment results."""

        print("\n========== ASSESSMENT RESULTS ==========")

        try:
            results = load_results()

            if not results:
                print("[!] No assessment results found.")
                return

            for index, result in enumerate(results, start=1):
                print("\n" + "-" * 55)
                print(f"Result {index}")

                target = result.get("target", "N/A")

                if isinstance(target, dict):
                    target = target.get("url", str(target))

                print(f"Target          : {target}")
                print(
                    f"Test Case       : "
                    f"{result.get('test_case', 'N/A')}"
                )
                print(
                    f"Assessment Mode : "
                    f"{result.get('assessment_mode', 'N/A')}"
                )
                print(
                    f"Status          : "
                    f"{result.get('status', 'N/A')}"
                )
                print(
                    f"Details         : "
                    f"{result.get('details', 'N/A')}"
                )
                print(
                    f"Timestamp       : "
                    f"{result.get('timestamp', 'N/A')}"
                )

            print("\n" + "=" * 55)
            print(f"Total Results: {len(results)}")

        except FileNotFoundError:
            print("[!] No result log file found.")

        except Exception as error:
            print(f"[!] Unable to load results: {error}")


    def generate_report(self):
        """Generate the XSS-PG security assessment report."""

        print("\n========== GENERATE SECURITY REPORT ==========")

        if not self.target:
            print("[!] Please configure a target first.")
            return

        try:
            report_path = generate_security_report(self.target)

            print("\n[+] Security report generation completed.")

            if report_path:
                print(f"Report: {report_path}")

        except Exception as error:
            print(f"\n[!] Report generation failed: {error}")


def main():
    """Launch XSS-PG."""

    application = XSSPGCLI()
    application.run()


if __name__ == "__main__":
    main()
