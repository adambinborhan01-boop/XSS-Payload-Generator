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
- Only authorized localhost targets are supported.
- Reflection Analysis uses approved harmless text markers.
- Reflected XSS Proof-of-Concept uses predefined controlled browser alerts.
- Manual Context Verification provides guidance without browser interaction.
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
from .security import is_yes_response
from .target.target_manager import TargetManager


class XSSPGCLI:
    """Main command-line interface for XSS-PG."""

    def __init__(self):
        self.target = None
        self.testing_config = None
        self.target_profile = None
        self.target_manager = TargetManager()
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

    
    def build_assessment_case(self, category_id, category_name, metadata):
        """Build a complete assessment record for an educational variant."""

        variant_id = metadata.get("variant_id")
        variant_name = metadata.get("name", "Unknown Variant")
        marker = metadata.get("safe_demo_marker")

        if not variant_id:
            print("[!] Educational variant ID is missing.")
            return None

        if not isinstance(marker, str) or marker not in ALLOWED_MARKERS:
            print(f"[!] No approved marker configured for {variant_id}.")
            return None

        return {
            "name": f"[{category_id}][{variant_id}] {variant_name}",
            "value": marker,

            # Educational variant identity
            "category_id": category_id,
            "category_name": category_name,
            "variant_id": variant_id,
            "variant_name": variant_name,

            # Educational metadata
            "technique": metadata.get("technique"),
            "context": metadata.get("context"),
            "type": metadata.get("type"),
            "description": metadata.get("description"),
            "purpose": metadata.get("purpose"),
            "assessment_method": metadata.get("assessment_method"),
            "execution_note": metadata.get("execution_note"),

            # Safe marker for Reflection Analysis
            "safe_demo_marker": marker,
        }


    def display_banner(self):
        print("\n" + "=" * 55)
        print("       XSS-PG - XSS PAYLOAD GENERATOR")
        print("          & AUTOMATED TESTING TOOL")
        print("=" * 55)
        print("[!] Authorized testing only.")
        print("[!] Localhost targets only.")
        print("[!] Reflection Analysis uses harmless text markers.")
        print("[!] Approved PoCs may execute controlled browser alerts.")
        print("[!] Manual Context Verification does not interact with the browser.")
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
        """Configure DVWA, WebGoat or a custom localhost application."""

        self.target_manager.display_target_options()

        choice = input(
            "\nSelect target type: "
        ).strip().lower()

        if choice == "b":
            return

        if choice == "1":
            target_type = "dvwa"
            heading = "CONFIGURE DVWA TARGET"

        elif choice == "2":
            target_type = "webgoat"
            heading = "CONFIGURE WEBGOAT TARGET"

        elif choice == "3":
            target_type = "custom"
            heading = "CONFIGURE CUSTOM TARGET"

        else:
            print("\n[!] Invalid target type selection.")
            return

        print("\n" + "=" * 55)
        print(heading.center(55))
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

            normalized_url = target_url.rstrip("/")

            profile = self.target_manager.create_target(
                target_type=target_type,
                target_url=normalized_url,
            )

            self.target_profile = profile
            self.target = profile.target_url

            # Load default testing configuration for supported profiles
            if target_type in ("dvwa", "webgoat"):
                self.testing_config = {
                    "page_path": profile.testing_page,
                    "input_selector": profile.input_selector,
                    "submit_selector": profile.submit_selector,
                }
            else:
                self.testing_config = None

            print("\n[+] Target configured successfully.")
            print(f"Target Type : {profile.name}")
            print(f"Target URL  : {self.target}")
            print("[+] Localhost restriction passed.")

            if target_type == "webgoat":
                print("[+] WebGoat default testing configuration loaded.")
                print("[!] Configure your own lesson URL in Option [2].")

            elif target_type == "dvwa":
                print("[+] DVWA testing configuration loaded.")

            else:
                print("[!] Configure the testing page and input selectors.")

        except ValueError as error:
            print(f"[!] Invalid target URL or port: {error}")

        except Exception as error:
            print(f"[!] Target configuration failed: {error}")

        
    def configure_testing_page(self):
        """Configure the relative testing page and input selector."""

        if not self.target:
            print("\n[!] Please configure a target first.")
            print("-" * 55)
            return

        # Load the existing DVWA configuration
        if (
            self.target_profile
            and self.target_profile.name == "DVWA"
        ):
            profile = self.target_profile

            self.testing_config = {
                "page_path": profile.testing_page,
                "input_selector": profile.input_selector,
                "submit_selector": profile.submit_selector,
            }

            print("\n" + "=" * 55)
            print("DVWA TESTING CONFIGURATION".center(55))
            print("=" * 55)

            print("\n[+] DVWA testing configuration already loaded.")
            print()
            print(f"Target URL      : {self.target}")
            print(f"Testing page    : {profile.testing_page}")
            print(f"Input selector  : {profile.input_selector}")
            print(f"Submit selector : {profile.submit_selector}")

            print("\n[+] Configuration ready.")
            return

        # Custom application configuration
        print("\n" + "=" * 55)
        print("CONFIGURE TESTING PAGE & INPUT".center(55))
        print("=" * 55)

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

        print("\n" + "-" * 55)
        print("             CONFIGURE INPUT")
        print("-" * 55)

        print("[!] How to identify the input field:")
        print("    1. Open the testing page and press F12.")
        print("    2. Select the 'Elements' tab.")
        print("    3. Click the element selection tool.")
        print("    4. Click the input field or Submit button.")
        print("    5. Identify its unique ID or name attribute.")

        print("\n[1] Input CSS Selector (Required)")
        print("    - Identifies the field where the testing marker is entered.")
        print("    - Prefer a unique ID or name selector.")
        print("    - Do not select Submit buttons.")

        print("\n    Examples:")
        print("    input[name='name']")
        print("    input[type='text']")
        print("    textarea[name='comment']")

        input_selector = input(
            "\nEnter input CSS selector: "
        ).strip()

        if not input_selector:
            print("[!] Input selector cannot be empty.")
            return

        print("\n" + "-" * 55)

        print("\n[2] Additional Input CSS Selector (Optional)")
        print("    - Configure this when the form requires another field.")
        print("    - Both configured inputs receive the same test value.")
        print("    - Leave blank for forms with only one input.")

        additional_input_selector = input(
            "\nEnter additional input CSS selector (optional): "
        ).strip()

        print("\n" + "-" * 55)
        print("\n[3] Submit CSS Selector")
        print("    - Identifies the form's Submit button.")
        print("    - Use a unique ID or name selector.")
        print("    - Required for automated assessments.")
        print("    - Manual context verification does not submit the form.")

        print("\n  Examples:")
        print("    input[name='submitMessage']")
        print("    button[type='submit']")
        print("    #submitButton")

        submit_selector = input(
            "\nEnter submit CSS selector (optional): "
        ).strip()

        self.testing_config = {
            "page_path": page_path,
            "input_selector": input_selector,
            "additional_input_selectors": (
                [additional_input_selector]
                if additional_input_selector
                else []
            ),
            "submit_selector": submit_selector or None,
        }

        print("\n" + "=" * 55)
        print("TESTING CONFIGURATION SAVED".center(55))
        print("=" * 55)

        print(f"Target      : {self.target}")
        print(f"Page path   : {page_path}")
        print(f"Input       : {input_selector}")
        if additional_input_selector:
            print(f"Additional Input : {additional_input_selector}")
        print(f"Submit Selector : {submit_selector or 'Not configured'}")

        if parts.query:
            print("[+] Query string detected and preserved.")

        if parts.fragment:
            print("[+] Browser fragment detected and preserved.")


    def assessment_menu(self):
        """Allow the user to select an assessment scope."""

        while True:
            print("\n" + "=" * 55)
            print("SELECT XSS-PG CATEGORY & RUN ASSESSMENT".center(55))
            print("=" * 55)

            print("[1] Variant Assessment")
            print("    - Select one XSS category.")
            print("    - Select one educational technique variant.")
            print("    - Run an assessment using the selected method.")
            print("    - View the result for the selected variant.")
            print("\n[2] Category Assessment")
            print("    - Select one XSS category.")
            print("    - Assess all available variants in that category.")
            print("    - Apply the selected assessment method to each variant.")
            print("    - View the assessment results.")
            print("\n[3] Full Assessment")
            print("    - Assess all available variants across all 9 categories.")
            print("    - Apply the selected assessment method to each variant.")
            print("    - Review the results from the full assessment.")
            print("\n[B] Back to Main Menu")
            print("=" * 55)

            choice = input(
                "\nSelect an option: "
            ).strip().lower()

            if choice == "1":
                result = self.browse_assessment_categories("single")

                if result == "main_menu":
                    return

                elif result == "previous_menu":
                    continue

            elif choice == "2":
                result = self.browse_assessment_categories("category")

                if result == "main_menu":
                    return

                elif result == "previous_menu":
                    continue

            elif choice == "3":
                result = self.run_full_assessment()

                if result == "main_menu":
                    return

                elif result == "previous_menu":
                    continue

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

            print("[B] Back to Previous Menu")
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
                result = self.run_category_assessment(
                    category_id,
                    category_name,
                    variants,
                )

                if result == "previous_menu":
                    return "previous_menu"

                if result == "main_menu":
                    return "main_menu"

                return

            # Select individual variant
            elif choice.isdigit():
                variant_index = int(choice) - 1

                if not 0 <= variant_index < len(variants):
                    print("\n[!] Invalid variant number.")
                    continue

                if assessment_type == "single":
                    selected_variant = variants[variant_index]

                    result = self.run_assessment(
                        category_id,
                        selected_variant,
                    )

                    if result == "previous_menu":
                        return "previous_menu"

                    if result == "main_menu":
                        return "main_menu"

                else:
                    print(
                        "\n[!] Individual variant selection "
                        "is only available in Variant Assessment."
                    )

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

        confirmation = input(
            "\nAssess all variants in this category? (yes/no, y/n): "
        )

        if not is_yes_response(confirmation):
            print("[!] Category assessment cancelled.")
            return

        return self.run_multiple_assessments(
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

        total_variants = 0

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

        print("\nSecurity Notice:")
        print("- Only approved harmless markers will be used.")
        print("- Only procedures approved for the selected method are used.")
        print("- Controlled PoCs may execute a browser alert.")
        print("- No external data exfiltration is performed.")
        print("- Results apply only to the tested input and context.")
        print("- Results do not automatically confirm XSS.")

        confirmation = input(
            "\nStart Full Assessment? (yes/no, y/n): "
        )

        if not is_yes_response(confirmation):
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

        return self.run_multiple_assessments(
            all_test_cases,
            full_assessment=True,
        )


    def run_multiple_assessments(
        self,
        variants,
        category_id=None,
        full_assessment=False,
    ):
        """Prepare and run selected educational variants."""

        print("\n" + "=" * 55)
        print("XSS ASSESSMENT DETAIL".center(55))
        print("=" * 55)

        if not self.target:
            print("[!] Please configure a target first.")
            return

        if not self.testing_config:
            print("[!] Please configure the testing page and input first.")
            return

        test_cases = []

        for item in variants:

            if full_assessment:
                current_category_id, metadata = item
                category_name = next(
                    (
                        category.get("category_name")
                        or category.get("category")
                        for category in get_categories()
                        if category.get("category_id") == current_category_id
                    ),
                    current_category_id,
                )
            else:
                current_category_id = category_id
                metadata = item

                category_name = current_category_id

            assessment_case = self.build_assessment_case(
                current_category_id,
                category_name,
                metadata,
            )

            if assessment_case is not None:
                test_cases.append(assessment_case)

        if not test_cases:
            print("[!] No valid assessment cases found.")
            return

        print("\nAssessment Summary:")
        print(f"Target          : {self.target}")
        print(f"Testing Page    : {self.testing_config['page_path']}")
        print(f"Input Selector  : {self.testing_config['input_selector']}")
        additional_input_selectors = self.testing_config.get(
            "additional_input_selectors",
            [],
        )
        if additional_input_selectors:
            print(
                "Additional Input Selectors: "
                + ", ".join(additional_input_selectors)
            )
        print(
            f"Submit Selector : "
            f"{self.testing_config.get('submit_selector') or 'Not configured'}"
        )
        print(f"Selected Variants: {len(test_cases)}")

        print("\nAssessment Safety Notice:")
        print("- Only authorised localhost targets are supported.")
        print("- Assessment method will be selected before testing.")
        print("- Each method uses its own approved assessment procedure.")
        print("- Results distinguish reflection from JavaScript execution.")

        run_confirmation = input(
            f"\nContinue with these {len(test_cases)} variants? (yes/no, y/n): "
        )

        if not is_yes_response(run_confirmation):
            print("[!] Assessment cancelled.")
            return

        try:
            print("\n[+] Preparing assessment session...")

            manager = AssessmentManager(
                target=self.target,
                test_cases=test_cases,
                testing_config=self.testing_config,
                security_settings=(
                    self.target_profile.security_settings
                    if self.target_profile
                    and self.target_profile.name == "DVWA"
                    else None
                ),
            )

            configuration_success = manager.configure_assessment()

            if not configuration_success:
                print("[!] Assessment configuration was cancelled or failed.")
                return

            print(
                f"\n[+] Starting assessment for "
                f"{len(test_cases)} selected educational variants..."
            )

            results = manager.run_assessments()

            if results == "previous_menu":
                return "previous_menu"

            if results == "main_menu":
                return "main_menu"

            self.results = results or []
            print("\n" + "=" * 55)
            print("             ASSESSMENT COMPLETED")
            print("=" * 55)

            print(f"\nTarget               : {self.target}")
            print(f"Selected Variants    : {len(test_cases)}")
            print(f"Results Returned     : {len(self.results)}")

            print("\n[+] Assessment process completed.")
            print("[+] Check the saved assessment logs below.")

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

                print("[B] Back to Previous Menu")
                print("[Q] Back to Main Menu")
                print("\n--------------------------------------------")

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
            print("[B] Back to Previous Menu")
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

        selected_test_case = self.build_assessment_case(
            category_id,
            category_name,
            metadata,
        )

        if selected_test_case is None:
            return

        print("\nVARIANT INFORMATION")
        print(f"{'Category':<19}: {category_id}")
        print(f"{'Variant':<19}: {variant_id}")
        print(f"{'Variant Name':<19}: {variant_name}")
        print(f"{'Assessment Method':<19}: Selected in next step")
        print(f"{'Testing Marker':<19}: {marker}")

        print("\nTARGET CONFIGURATION")
        print(f"{'Target URL':<19}: {self.target}")
        print(
            f"{'Testing Page':<19}: "
            f"{self.testing_config['page_path']}"
        )
        print(
            f"{'Input Selector':<19}: "
            f"{self.testing_config['input_selector']}"
        )
        additional_input_selectors = self.testing_config.get(
            "additional_input_selectors",
            [],
        )
        if additional_input_selectors:
            print(
                f"{'Additional Inputs':<19}: "
                f"{', '.join(additional_input_selectors)}"
            )
        print(
            f"{'Submit Selector':<19}: "
            f"{self.testing_config['submit_selector'] or 'Not configured'}"
        )

        print("\nASSESSMENT SAFETY")
        print("- Only authorised localhost targets are supported.")
        print("- Only the selected variant will be assessed.")
        print("- Reflection Analysis uses harmless text markers.")
        print("- Approved PoCs may execute controlled browser alerts.")
        print("- Manual Context Verification does not interact with the browser.")
        print("- No external data exfiltration is performed.")
        print("- Reflection alone does not confirm XSS.")

        run_confirmation = input(
            f"\nRun assessment for {variant_id} only? (yes/no, y/n): "
        )

        if not is_yes_response(run_confirmation):
            print("[!] Assessment cancelled.")
            return
        
        manager = None

        try:
            manager = AssessmentManager(
                target=self.target,
                test_cases=[selected_test_case],
                testing_config=self.testing_config,
                security_settings=(
                    self.target_profile.security_settings
                    if self.target_profile
                    and self.target_profile.name == "DVWA"
                    else None
                ),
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

            results = manager.run_assessments()

            if results == "previous_menu":
                return "previous_menu"

            if results == "main_menu":
                return "main_menu"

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
