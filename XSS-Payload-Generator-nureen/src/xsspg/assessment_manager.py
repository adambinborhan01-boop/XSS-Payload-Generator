"""
assessment_manager.py - XSS-PG Assessment Management Engine

Purpose:
- Manage the XSS-PG assessment workflow.
- Validate authorized local testing targets and configurations.
- Support three assessment methods:
    1. Reflection Analysis.
    2. Reflected XSS Proof-of-Concept.
    3. Manual Context Verification.
- Validate educational variants against their assessment plans.
- Manage browser authentication and assessment authorization.
- Coordinate automated browser assessments.
- Display manual context-verification guidelines.
- Record assessment results, observations and session IDs.

Security:
- Only authorized localhost targets are supported.
- Enforces local-origin restrictions during target availability checks.
- Requires authorization acknowledgement before assessment.
- Uses approved harmless markers for Reflection Analysis.
- Accepts only predefined PoC definitions for PoC assessments.
- Requires explicit confirmation before form submission.
- Does not perform external target testing.
- Does not perform data exfiltration.
- Clears authentication credential references after assessment.
"""

import re
import uuid
import msvcrt

from getpass import getpass
from urllib.request import (
    Request,
    build_opener,
    HTTPRedirectHandler,
    ProxyHandler,
)
from urllib.error import URLError, HTTPError
from urllib.parse import urljoin, urlsplit, unquote

from .security import (
    ScopeError,
    is_yes_response,
    normalize_local_target,
)
from .browser_test import BrowserAssessmentSession
from .results_log import save_result
from .markers import ALLOWED_MARKERS
from .poc_payloads import VARIANT_POC_CATALOG
from .context_assessment import SUPPORTED_CONTEXT_TYPES
from .manual_guides import get_manual_guide


class SafeLocalRedirectHandler(HTTPRedirectHandler):

    def __init__(self, target):
        super().__init__()
        self.target = normalize_local_target(target)
        self.target_parts = urlsplit(self.target)

    def redirect_request(
        self,
        req,
        fp,
        code,
        msg,
        headers,
        newurl,
    ):
        try:
            destination = urljoin(req.full_url, newurl)
            destination_parts = urlsplit(destination)

            if destination_parts.scheme != self.target_parts.scheme:
                return None

            if (
                destination_parts.username is not None
                or destination_parts.password is not None
            ):
                return None

            same_origin = (
                destination_parts.scheme == self.target_parts.scheme
                and destination_parts.hostname == self.target_parts.hostname
                and destination_parts.port == self.target_parts.port
            )

            if not same_origin:
                return None

            normalize_local_target(
                f"{destination_parts.scheme}://"
                f"{destination_parts.netloc}"
            )

            return super().redirect_request(
                req,
                fp,
                code,
                msg,
                headers,
                destination,
            )

        except (ScopeError, ValueError):
            return None


class AssessmentManager:

    def __init__(
        self,
        target,
        test_cases,
        testing_config=None,
        security_settings=None,
    ):
        self.target = target
        self.test_cases = list(test_cases or [])
        self.testing_config = testing_config or {}
        self.security_settings = security_settings
        self.assessment_method = None
        self.mode_config = None
        self.login_config = None
        self.session_id = None

    def create_session_id(self):
        self.session_id = str(uuid.uuid4())
        return self.session_id

    def get_test_metadata(self, test_case):

        if not isinstance(test_case, dict):
            return {
                "category_id": None,
                "category_name": None,
                "variant_id": None,
                "variant_name": None,
            }

        name = str(test_case.get("name") or "")

        category_match = re.search(
            r"\bCAT-\d{2}\b",
            name,
            re.IGNORECASE,
        )

        variant_match = re.search(
            r"\b(ST|EH|SVG|AT|URL|JS|DOM|CSS|HTML)-\d{2}\b",
            name,
            re.IGNORECASE,
        )

        category_id = (
            test_case.get("category_id")
            or (
                category_match.group(0).upper()
                if category_match else None
            )
        )

        variant_id = (
            test_case.get("variant_id")
            or (
                variant_match.group(0).upper()
                if variant_match else None
            )
        )

        return {
            "category_id": category_id,
            "category_name": test_case.get("category_name"),
            "variant_id": variant_id,
            "variant_name": (
                test_case.get("variant_name")
                or name
                or "Unknown Variant"
            ),
        }

    @staticmethod
    def classify_observation(message, completed):

        details = str(message or "").lower()

        classifications = (
            ("javascript executed", "JavaScript Executed"),
            ("reflected but not executed", "Reflected But Not Executed"),
            ("execution not observed", "Execution Not Observed"),
            ("input reflected", "Input Reflected"),
            ("marker reflected", "Marker Reflected"),
            ("marker not reflected", "Marker Not Reflected"),
            ("marker not found", "Marker Not Found"),
            ("html body context", "HTML Body Context"),
            ("html attribute context", "HTML Attribute Context"),
            ("javascript context", "JavaScript Context"),
            ("url context", "URL Context"),
            ("other html context", "Other HTML Context"),
        )

        for phrase, classification in classifications:
            if phrase in details:
                return classification

        if any(
            phrase in details
            for phrase in (
                "inconclusive",
                "unable to determine",
                "manual review required",
                "invalid selection",
            )
        ):
            return "Inconclusive"

        return "Not Recorded"

    def validate_target(self):

        try:
            self.target = normalize_local_target(self.target)
            print("[+] Target scope validated.")
            return True

        except ScopeError as exc:
            print(f"[-] Target validation failed: {exc}")
            return False

    def validate_testing_configuration(self):

        page_path = self.testing_config.get("page_path")
        input_selector = self.testing_config.get("input_selector")
        additional_input_selectors = self.testing_config.get(
            "additional_input_selectors",
            [],
        )
        submit_selector = self.testing_config.get("submit_selector")

        if not isinstance(page_path, str) or not page_path.strip():
            print("[-] Testing page path is missing.")
            return False

        page_path = page_path.strip()
        page_parts = urlsplit(page_path)
        decoded_path = unquote(page_parts.path)

        if (
            page_parts.scheme
            or page_parts.netloc
            or not page_parts.path.startswith("/")
            or page_parts.path.startswith("//")
            or "\\" in page_path
            or "\x00" in page_path
            or any(ord(character) < 32 for character in page_path)
        ):
            print("[-] Invalid testing page path.")
            return False

        if any(
            segment in {".", ".."}
            for segment in decoded_path.split("/")
        ):
            print("[-] Path traversal is not permitted.")
            return False

        if (
            not isinstance(input_selector, str)
            or not input_selector.strip()
        ):
            print("[-] Input CSS selector is missing.")
            return False

        if len(input_selector) > 500:
            print("[-] Input CSS selector is too long.")
            return False

        if any(ord(character) < 32 for character in input_selector):
            print("[-] Input CSS selector contains invalid characters.")
            return False

        if additional_input_selectors is None:
            additional_input_selectors = []

        if not isinstance(additional_input_selectors, (list, tuple)):
            print("[-] Additional input selectors must be a list.")
            return False

        for selector in additional_input_selectors:
            if not isinstance(selector, str) or not selector.strip():
                print("[-] An additional input selector is invalid.")
                return False

            if len(selector) > 500:
                print("[-] An additional input selector is too long.")
                return False

            if any(ord(character) < 32 for character in selector):
                print(
                    "[-] An additional input selector contains "
                    "invalid characters."
                )
                return False

        if submit_selector is not None:

            if not isinstance(submit_selector, str):
                print("[-] Submit CSS selector must be a string.")
                return False

            if not submit_selector.strip():
                print("[-] Submit CSS selector cannot be blank.")
                return False

            if len(submit_selector) > 500:
                print("[-] Submit CSS selector is too long.")
                return False

            if any(ord(character) < 32 for character in submit_selector):
                print("[-] Submit CSS selector contains invalid characters.")
                return False

        return True

    def check_target_availability(self):

        try:
            target = normalize_local_target(self.target)
            page_path = self.testing_config.get("page_path")

            if not isinstance(page_path, str) or not page_path.strip():
                print("[-] Testing page path is missing.")
                return False

            testing_url = urljoin(
                target.rstrip("/") + "/",
                page_path.lstrip("/"),
            )

            print(f"[*] Checking testing page: {testing_url}")

            request = Request(
                testing_url,
                headers={
                    "User-Agent": "XSS-PG Local Assessment Tool"
                },
                method="GET",
            )

            opener = build_opener(
                ProxyHandler({}),
                SafeLocalRedirectHandler(target),
            )

            response = opener.open(request, timeout=5)
            status_code = response.getcode()
            response.close()

            if 200 <= status_code < 400:
                print(
                    f"[+] Testing page is reachable "
                    f"(HTTP {status_code})."
                )
                return True

            print(f"[-] Testing page returned HTTP {status_code}.")
            return False

        except HTTPError as exc:
            print(f"[-] Testing page returned HTTP error: {exc.code}")
            return False

        except URLError as exc:
            print(f"[-] Testing page connection failed: {exc.reason}")
            return False

        except (ScopeError, ValueError) as exc:
            print(f"[-] Target scope error: {exc}")
            return False

        except Exception as exc:
            print(
                f"[-] Availability check failed: "
                f"{type(exc).__name__}: {exc}"
            )
            return False

    def get_variant_plan(self, test_case):

        metadata = self.get_test_metadata(test_case)
        variant_id = metadata.get("variant_id")

        if not variant_id:
            return None

        variant_id = variant_id.upper()

        return VARIANT_POC_CATALOG.get(variant_id)

    def get_poc_definition(self, variant_id):

        if not isinstance(variant_id, str):
            return None

        variant_id = variant_id.upper()

        variant = VARIANT_POC_CATALOG.get(variant_id)

        if not isinstance(variant, dict):
            return None

        poc_definition = variant.get("poc")

        if not isinstance(poc_definition, dict):
            return None

        return poc_definition

    def validate_test_case(self, test_case):

        if not isinstance(test_case, dict):
            print("[-] Invalid test case format.")
            return False

        metadata = self.get_test_metadata(test_case)
        variant_id = metadata.get("variant_id")

        if not variant_id:
            print("[-] Test case does not contain a valid variant ID.")
            return False

        plan = self.get_variant_plan(test_case)

        if not plan:
            print(f"[-] No assessment plan exists for {variant_id}.")
            return False

        if self.assessment_method == "reflection_analysis":

            marker = test_case.get("value")

            if not isinstance(marker, str) or marker not in ALLOWED_MARKERS:
                print("[-] Only approved harmless markers are accepted.")
                return False

            return True

        if self.assessment_method == "reflected_poc":

            if plan.get("assessment_type") != "CONTROLLED_POC":
                print(
                    f"[-] {variant_id} does not have a "
                    "controlled PoC assessment plan."
                )
                return False

            poc_definition = self.get_poc_definition(variant_id)

            if not poc_definition:
                print(f"[-] No controlled PoC exists for {variant_id}.")
                return False

            if (
                not poc_definition.get("value")
                or not poc_definition.get("expected_alert")
            ):
                print(f"[-] The PoC definition for {variant_id} is incomplete.")
                return False

            return True

        if self.assessment_method == "manual":

            manual_guide = get_manual_guide(variant_id)

            if not manual_guide:
                print(
                    f"[-] No Manual Context Verification guide "
                    f"exists for {variant_id}."
                )
                return False

            return True

        print("[-] Unsupported assessment method.")
        return False

    def configure_browser_login(self):

        print("\n" + "=" * 55)
        print("BROWSER AUTHENTICATION SETUP".center(55))
        print("=" * 55)

        answer = input(
            "\nDoes this application require login first? (yes/no, y/n): "
        )

        if not is_yes_response(answer):
            return {
                "login_required": False,
                "login_path": "/login.php",
                "username": None,
                "password": None,
            }

        login_path = input(
            "\nLogin Page Path (example: /login.php or "
            "/index.php?page=login.php): "
        ).strip()

        if not login_path:
            login_path = "/login.php"

        login_parts = urlsplit(login_path)
        decoded_login_path = unquote(login_parts.path)

        if (
            not login_path.startswith("/")
            or login_path.startswith("//")
            or login_parts.scheme
            or login_parts.netloc
            or login_parts.fragment
            or "\\" in login_path
            or "\x00" in login_path
            or any(
                segment in {".", ".."}
                for segment in decoded_login_path.split("/")
            )
            or any(ord(character) < 32 for character in login_path)
        ):
            print("[-] Invalid login page path.")
            return None

        username = input("Username: ").strip()
        password = getpass("Password: ")

        if not username or not password:
            print("[-] Username and password cannot be empty.")
            return None

        return {
            "login_required": True,
            "login_path": login_path,
            "username": username,
            "password": password,
        }

    def confirm_authorization(self):

        print("\n" + "=" * 55)
        print("XSS-PG AUTHORIZATION AGREEMENT".center(55))
        print("=" * 55)

        print("Before continuing, confirm the following:")
        print("\n[1] I own this application or have permission")
        print("    to perform security testing.")
        print("\n[2] The configured target is within my")
        print("    authorized testing scope.")
        print("\n[3] I understand that XSS-PG will interact")
        print("    with the configured testing page.")
        print("\n[4] I understand that the selected assessment")
        print("    method may submit the configured form.")
        print("\n[5] I will stop testing if the target is")
        print("    outside the authorized scope.")
        print("-" * 55)

        answer = input(
            "\nDo you agree to these conditions? (yes/no, y/n): "
        )

        if is_yes_response(answer):
            print("\n[+] Authorization acknowledgement recorded.")
            return True

        print("\n[!] Authorization not confirmed.")
        print("[!] Assessment cancelled.")
        return False

    def configure_assessment_method(self):

        print("\n" + "=" * 55)
        print("SELECT ASSESSMENT METHOD".center(55))
        print("=" * 55)

        print("[1] Reflection Analysis")
        print("    - Uses approved harmless text markers.")
        print("    - Fills each configured input field with the same marker.")
        print("    - Submits the configured form after confirmation.")
        print("    - Checks whether the marker appears in the response.")
        print("    - Does not test JavaScript execution.")

        print("\n[2] Reflected XSS Proof-of-Concept")
        print("    - Uses the PoC assigned to the selected variant.")
        print("    - Only implemented controlled PoCs are accepted.")
        print("    - Submits the configured form after confirmation.")
        print("    - Checks for the expected browser alert.")

        print("\n[3] Manual Context Verification")
        print("    - Displays context-verification guidance.")
        print("    - Explains how to inspect input handling.")
        print("    - Does not launch Chromium or interact with the target.")

        print("\n[B] Back to Previous Menu")
        print("-" * 55)

        while True:

            choice = input(
                "\nSelect Assessment Method: "
            ).strip().lower()

            if choice == "1":
                return "reflection_analysis"

            if choice == "2":
                return "reflected_poc"

            if choice == "3":
                return "manual"

            if choice == "b":
                return None

            print("[!] Invalid selection. Please try again.")

    def confirm_form_submission(self, method_name):

        print("\n" + "=" * 55)
        print("FORM SUBMISSION CONFIRMATION".center(55))
        print("=" * 55)

        print(f"\nSelected method: {method_name}")
        print("\nThe configured form will be submitted for each valid test case.")

        print("\nThe assessment will:")
        print("- Use only values approved for the selected method.")
        print("- Interact with the configured local testing page.")
        print("- Remain within the configured local origin.")

        print("\nThe assessment will not:")
        print("- Collect or transmit application data.")
        print("- Access application cookies or credentials.")
        print("- Navigate to an external target.")

        answer = input(
            "\nAllow form submission for this assessment run? "
            "(yes/no, y/n): "
        )

        if is_yes_response(answer):
            print("\n[+] Form submission confirmed.")
            return True

        print("\n[!] Form submission was not confirmed.")
        return False


    @staticmethod
    def display_manual_context_guidelines(
        test_case=None,
        plan=None,
        guide_number=1,
        total_guides=1,
    ):

        variant_id = None

        if isinstance(test_case, dict):
            variant_id = test_case.get("variant_id")

            if not variant_id:
                name = str(test_case.get("name") or "")
                variant_match = re.search(
                    r"\b(ST|EH|SVG|AT|URL|JS|DOM|CSS|HTML)-\d{2}\b",
                    name,
                    re.IGNORECASE,
                )

                if variant_match:
                    variant_id = variant_match.group(0).upper()

        if not variant_id:
            print("\n[-] Manual guide could not identify the selected variant.")
            return False

        guide = get_manual_guide(variant_id)

        if not guide:
            print(f"\n[-] No manual guide found for {variant_id}.")
            return False

        print("\n" + "=" * 55)
        print("XSS-PG MANUAL GUIDE".center(55))
        print("=" * 55)

        print(f"\nCategory : {guide['category_id']} - {guide['category_name']}")
        print(f"Variant  : {guide['variant_id']} - {guide['variant_name']}")
        print(f"\nGuide {guide_number} of {total_guides}")

        print("\n" + "-" * 55)
        print("1. OBJECTIVE")
        print("-" * 55)
        print(guide["objective"])

        print("\n" + "-" * 55)
        print("2. TESTING PREPARATION")
        print("-" * 55)

        for index, instruction in enumerate(guide["testing_preparation"], 1):
            print(f"{index}. {instruction}")

        print("\n" + "-" * 55)
        print("3. MANUAL VERIFICATION PROCEDURE")
        print("-" * 55)

        for procedure in guide["procedure"]:
            print(f"\nSTEP {procedure['step']}: {procedure['title']}")

            for index, instruction in enumerate(
                procedure["instructions"], 1
            ):
                print(f"  {index}. {instruction}")

        print("\n" + "-" * 55)
        print("4. OBSERVATION AND INTERPRETATION")
        print("-" * 55)

        for item in guide["observation_interpretation"]:
            print(f"\nObservation     : {item['observation']}")
            print(f"Interpretation  : {item['interpretation']}")

        print("\n" + "-" * 55)
        print("5. SECURITY RECOMMENDATIONS")
        print("-" * 55)

        for index, recommendation in enumerate(
            guide["security_recommendations"], 1
        ):
            print(f"{index}. {recommendation}")

        print("\n" + "-" * 55)
        print("6. EXPECTED OUTPUT")
        print("-" * 55)
        print(guide["expected_output"])

        print("\n" + "-" * 55)
        print("IMPORTANT LIMITATIONS")
        print("-" * 55)

        for index, limitation in enumerate(guide["limitations"], 1):
            print(f"{index}. {limitation}")

        return True

    def configure_assessment(self):

        if not self.confirm_authorization():
            return False

        if not self.validate_target():
            return False

        if not self.test_cases:
            print("[-] No educational variants were selected.")
            return False

        assessment_method = self.configure_assessment_method()

        if assessment_method is None:
            print("[-] Assessment configuration cancelled.")
            return False

        self.assessment_method = assessment_method

        if assessment_method == "manual":

            valid_cases = []

            for test_case in self.test_cases:
                if self.validate_test_case(test_case):
                    valid_cases.append(test_case)

            if not valid_cases:
                print(
                    "[-] No selected variants support "
                    "Manual Context Verification."
                )
                return False

            if len(valid_cases) != len(self.test_cases):
                print(
                    "[-] Some selected variants are not supported "
                    "by Manual Context Verification."
                )
                return False

            self.mode_config = {
                "assessment_method": "manual",
            }

            print("\n[+] Manual Context Verification selected.")
            print(f"[+] Valid test cases: {len(valid_cases)}")

            return True

        if not self.validate_testing_configuration():
            print("[-] Testing page configuration is invalid.")
            return False

        if not self.testing_config.get("submit_selector"):
            print("[-] This method requires a Submit CSS Selector.")
            print("    Configure the submit selector before continuing.")
            return False

        valid_cases = []

        for test_case in self.test_cases:
            if self.validate_test_case(test_case):
                valid_cases.append(test_case)

        if not valid_cases:
            print("[-] No selected variants support this assessment method.")
            return False

        if len(valid_cases) != len(self.test_cases):
            print(
                "\n[!] Some selected variants do not support "
                "the chosen assessment method."
            )
            print(
                "[!] For this run, every selected variant must "
                "have a valid test procedure."
            )
            return False

        if assessment_method == "reflection_analysis":
            method_name = "Reflection Analysis"
        else:
            method_name = "Reflected XSS Proof-of-Concept"

        if not self.confirm_form_submission(method_name):
            return False

        login_config = self.configure_browser_login()

        if login_config is None:
            print("[-] Authentication configuration failed.")
            return False

        self.login_config = login_config

        self.mode_config = {
            "assessment_method": assessment_method,
        }

        print("\n[+] Assessment configuration completed.")
        print(f"[+] Selected method: {method_name}")
        print(
            f"[+] Input selector: "
            f"{self.testing_config['input_selector']}"
        )
        additional_input_selectors = self.testing_config.get(
            "additional_input_selectors",
            [],
        )
        if additional_input_selectors:
            print(
                "[+] Additional input selectors: "
                + ", ".join(additional_input_selectors)
            )
        print(
            f"[+] Submit selector: "
            f"{self.testing_config['submit_selector']}"
        )
        print(f"[+] Valid test cases: {len(valid_cases)}")

        return True

    def clear_credentials(self):

        if self.login_config is not None:
            self.login_config["username"] = None
            self.login_config["password"] = None

        self.login_config = None
        print("[*] Authentication credential references cleared.")

    def _record(
        self,
        test_case,
        status,
        details,
        assessment_mode=None,
        observation_status=None,
    ):

        try:

            if isinstance(test_case, dict):
                test_name = test_case.get(
                    "name",
                    "Unknown Test Case",
                )
            else:
                test_name = str(test_case)

            metadata = self.get_test_metadata(test_case)

            log_path = save_result(
                target=self.target,
                test_case=test_name,
                status=status,
                details=details,
                assessment_mode=assessment_mode,
                testing_page=self.testing_config.get("page_path"),
                input_selector=", ".join(
                    [
                        self.testing_config.get("input_selector", ""),
                        *(
                            self.testing_config.get(
                                "additional_input_selectors",
                                [],
                            )
                            or []
                        ),
                    ]
                ),
                category_id=metadata["category_id"],
                category_name=metadata["category_name"],
                variant_id=metadata["variant_id"],
                variant_name=metadata["variant_name"],
                observation_status=observation_status,
                session_id=self.session_id,
            )

            if log_path:
                print("[+] Assessment result recorded.")
            else:
                print("[-] Assessment result could not be saved.")

        except Exception as exc:
            print(
                f"[-] Could not save assessment result: "
                f"{type(exc).__name__}: {exc}"
            )


    def run_manual_verification(self):

        self.create_session_id()
        total_guides = len(self.test_cases)

        print("\n" + "=" * 55)
        print("XSS-PG MANUAL VERIFICATION SESSION".center(55))
        print("=" * 55)
        print(f"\n[+] Assessment Session ID: {self.session_id}")
        print("[+] Assessment method: Manual Context Verification")
        print("[+] No browser automation will be performed.")
        print("[+] Read each guide and follow the instructions manually.")

        if total_guides == 0:
            print("[-] No manual guides were selected.")
            return []

        results = []

        if total_guides == 1:
            test_case = self.test_cases[0]

            print("\n" + "=" * 65)
            print("MANUAL GUIDE 1/1".center(65))
            print("=" * 65)

            guide_displayed = self.display_manual_context_guidelines(
                test_case=test_case,
                plan=None,
            )

            if not guide_displayed:
                print("[-] Unable to display this manual guide.")
                return []

            message = (
                "Manual Context Verification guidance displayed. "
                "No browser interaction or automated assessment performed."
            )
            self._record(
                test_case,
                "Guide Displayed",
                message,
                assessment_mode="Manual Context Verification",
                observation_status="Guideline Displayed",
            )
            results.append({
                "completed": True,
                "message": message,
                "target": self.target,
                "test_case": test_case.get("name"),
            })

            while True:
                print("\n" + "-" * 55)
                print("[B] Back to Previous Menu")
                print("[Q] Back to Main Menu")
                choice = input("\nSelect an option: ").strip().lower()

                if choice == "b":
                    print("\n[!] Returning to previous menu.")
                    return "previous_menu"
                if choice == "q":
                    print("\n[!] Returning to main menu.")
                    return "main_menu"
                print("[!] Invalid selection. Please try again.")

        # Multiple guides: remain in this loop until B or Q is pressed.
        current_index = 0
        recorded_guides = set()

        while True:
            test_case = self.test_cases[current_index]

            guide_displayed = self.display_manual_context_guidelines(
                test_case=test_case,
                plan=None,
            )

            metadata = self.get_test_metadata(test_case)
            variant_id = metadata.get("variant_id")

            # Save a result only the first time this guide is displayed.
            if guide_displayed and variant_id not in recorded_guides:
                message = (
                    "Manual Context Verification guidance displayed. "
                    "No browser interaction or automated assessment performed."
                )
                self._record(
                    test_case,
                    "Guide Displayed",
                    message,
                    assessment_mode="Manual Context Verification",
                    observation_status="Guideline Displayed",
                )
                results.append({
                    "completed": True,
                    "message": message,
                    "target": self.target,
                    "test_case": test_case.get("name"),
                })
                recorded_guides.add(variant_id)
            elif not guide_displayed:
                print("[-] Unable to display this manual guide.")

            print("\n" + "-" * 55)
            print("[←] Previous Guide")
            print("[→] Next Guide")
            print("[B] Back to Previous Menu")
            print("[Q] Back to Main Menu")
            print("\nUse LEFT / RIGHT arrow keys to browse guides.")
            print("-" * 55)
            print("\nSelect an option: ", end="", flush=True)

            choice = None
            while choice is None:
                key = msvcrt.getch()

                if key in (b"\x00", b"\xe0"):
                    arrow = msvcrt.getch()
                    if arrow == b"K":
                        choice = "left"
                    elif arrow == b"M":
                        choice = "right"
                else:
                    character = key.decode("utf-8", errors="ignore").lower()
                    if character == "b":
                        choice = "b"
                        print("b")
                    elif character == "q":
                        choice = "q"
                        print("q")

            if choice == "left":
                current_index = (current_index - 1) % total_guides
            elif choice == "right":
                current_index = (current_index + 1) % total_guides
            elif choice == "b":
                print("\n[!] Returning to previous menu.")
                return "previous_menu"
            elif choice == "q":
                print("\n[!] Returning to main menu.")
                return "main_menu"

    def run_assessments(self, test_cases=None):

        if test_cases is not None:
            self.test_cases = list(test_cases)

        if self.assessment_method == "manual":
            return self.run_manual_verification()

        if self.assessment_method not in (
            "reflection_analysis",
            "reflected_poc",
        ):
            print("[-] Assessment method is not configured or supported.")
            return []

        self.create_session_id()

        print("\n" + "=" * 55)
        print("XSS-PG AUTOMATED ASSESSMENT".center(55))
        print("=" * 55)
        print(f"[+] Assessment Session ID: {self.session_id}")

        if not self.validate_target():
            self.clear_credentials()
            return []

        if not self.validate_testing_configuration():
            self.clear_credentials()
            return []

        page_path = self.testing_config.get("page_path")
        input_selector = self.testing_config.get("input_selector")
        input_selectors = [
            input_selector,
            *(
                self.testing_config.get("additional_input_selectors", [])
                or []
            ),
        ]
        submit_selector = self.testing_config.get("submit_selector")

        if not submit_selector:
            print("[-] A Submit CSS selector is required.")
            self.clear_credentials()
            return []

        if self.login_config is None:
            print("[-] Authentication configuration is missing.")
            self.clear_credentials()
            return []

        if not self.check_target_availability():
            self.clear_credentials()
            return []

        valid_test_cases = []

        for test_case in self.test_cases:

            if self.validate_test_case(test_case):
                valid_test_cases.append(test_case)

            else:
                self._record(
                    test_case,
                    "Failed",
                    "Test case validation failed.",
                    assessment_mode=self.assessment_method,
                    observation_status="Not Recorded",
                )

        if not valid_test_cases:
            print("[-] No valid test cases to assess.")
            self.clear_credentials()
            return []

        if self.assessment_method == "reflection_analysis":
            mode_name = "Reflection Analysis"
        else:
            mode_name = "Reflected XSS Proof-of-Concept"

        print(f"\n[+] Assessment method: {mode_name}")
        print(f"[+] Target: {self.target}")
        print(f"[+] Testing page: {page_path}")
        print(f"[+] Input selectors: {', '.join(input_selectors)}")
        print(f"[+] Submit selector: {submit_selector}")
        print(f"[+] Valid test cases: {len(valid_test_cases)}")

        results = []
        processed_count = 0

        try:

            login = self.login_config

            with BrowserAssessmentSession(
                target=self.target,
                login_required=login["login_required"],
                login_path=login["login_path"],
                username=login["username"],
                password=login["password"],
                security_settings=self.security_settings,
                timeout_ms=5000,
            ) as browser_session:

                print("\n[+] Browser session started.")

                if login["login_required"]:
                    print(
                        "[+] Authentication was configured "
                        "for this browser session."
                    )

                for index, test_case in enumerate(
                    valid_test_cases,
                    start=1,
                ):

                    print(
                        f"\n========== TEST CASE "
                        f"{index}/{len(valid_test_cases)} =========="
                    )
                    print(f"[+] Test case: {test_case['name']}")

                    try:

                        if self.assessment_method == "reflection_analysis":

                            browser_result = browser_session.analyze_reflection(
                                page_path=page_path,
                                input_selector=input_selectors,
                                submit_selector=submit_selector,
                                marker=test_case["value"],
                            )

                        else:

                            metadata = self.get_test_metadata(test_case)
                            variant_id = metadata["variant_id"]

                            poc_definition = self.get_poc_definition(
                                variant_id
                            )

                            if not poc_definition:
                                raise ValueError(
                                    f"No controlled PoC is available "
                                    f"for {variant_id}."
                                )

                            browser_result = browser_session.analyze_poc(
                                page_path=page_path,
                                input_selector=input_selectors,
                                submit_selector=submit_selector,
                                variant_id=variant_id,
                            )

                        print("\n--- Browser Assessment Result ---")
                        print(browser_result.message)

                        status = (
                            "Completed"
                            if browser_result.completed
                            else "Failed"
                        )

                        observation_status = self.classify_observation(
                            browser_result.message,
                            browser_result.completed,
                        )

                        self._record(
                            test_case,
                            status,
                            browser_result.message,
                            assessment_mode=mode_name,
                            observation_status=observation_status,
                        )

                        results.append(browser_result)
                        processed_count += 1

                    except Exception as exc:

                        error_message = (
                            f"Assessment error: "
                            f"{type(exc).__name__}: {exc}"
                        )

                        print(f"[-] {error_message}")

                        self._record(
                            test_case,
                            "Failed",
                            error_message,
                            assessment_mode=mode_name,
                            observation_status="Not Recorded",
                        )

                        results.append(None)
                        processed_count += 1

        except Exception as exc:

            error_message = (
                f"Browser session failed: "
                f"{type(exc).__name__}: {exc}"
            )

            print(f"[-] {error_message}")

            for test_case in valid_test_cases[processed_count:]:

                self._record(
                    test_case,
                    "Failed",
                    error_message,
                    assessment_mode=mode_name,
                    observation_status="Not Recorded",
                )

        finally:
            self.clear_credentials()

        print("\n" + "=" * 55)
        print("ASSESSMENT FINISHED".center(55))
        print("=" * 55)
        print(f"[+] Assessment Session ID: {self.session_id}")
        print("[+] Browser assessment session closed.")

        return results

    def run_assessment(self, test_case):

        results = self.run_assessments([test_case])

        if results:
            return results[0]

        return None

