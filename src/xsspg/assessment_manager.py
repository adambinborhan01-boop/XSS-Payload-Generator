
"""
assessment_manager.py - XSS-PG Assessment Integration Layer

Coordinates:
- Local target validation
- Same-origin redirect protection
- Testing page availability checking
- Test case validation
- Optional browser authentication
- Visible Chromium browser session
- Reuse of one authenticated session across test cases
- Harmless marker observation
- Manual reflection review
- Assessment result logging
- Category and variant metadata
- Assessment session identification

Security:
- Only authorized localhost targets are permitted.
- Only approved harmless text markers are accepted.
- Testing form submission is not automated.
- Reflection review requires operator interaction.
- Credentials are not written to result logs.
"""

import re
import uuid

from urllib.request import (
    Request,
    build_opener,
    HTTPRedirectHandler,
    ProxyHandler,
)

from urllib.error import URLError, HTTPError
from urllib.parse import urljoin, urlsplit
from getpass import getpass

from .security import ScopeError, normalize_local_target
from .browser_test import BrowserAssessmentSession
from .results_log import save_result
from .markers import ALLOWED_MARKERS


# --------------------------------------------------
# SAFE LOCAL REDIRECT HANDLER
# --------------------------------------------------

class SafeLocalRedirectHandler(HTTPRedirectHandler):
    """
    Allows redirects only when they remain on the
    configured local target origin.

    External redirects are blocked.
    """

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

            if destination_parts.scheme != "http":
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


# --------------------------------------------------
# ASSESSMENT MANAGER
# --------------------------------------------------

class AssessmentManager:
    """
    Manages the XSS-PG assessment workflow.

    One BrowserAssessmentSession is used for all test cases
    in a single assessment run.

    One session ID is shared by all records generated
    during the same run.
    """

    def __init__(
        self,
        target,
        test_cases,
        testing_config=None,
    ):
        self.target = target
        self.test_cases = test_cases

        self.testing_config = testing_config or {}

        # Assessment configuration.
        self.mode_config = None
        self.login_config = None

        # Generated once for each assessment run.
        self.session_id = None

    # --------------------------------------------------
    # SESSION IDENTIFICATION
    # --------------------------------------------------

    def create_session_id(self):
        """Generate a unique assessment session identifier."""

        self.session_id = str(uuid.uuid4())

        return self.session_id

    # --------------------------------------------------
    # TEST CASE METADATA
    # --------------------------------------------------

    def get_test_metadata(self, test_case):
        """
        Retrieve category and variant metadata.

        Supports explicitly provided metadata and names such as:
            [CAT-06][JS-02] Double-Quoted String

        Existing test cases containing only name and value
        remain supported.
        """

        if not isinstance(test_case, dict):
            return {
                "category_id": None,
                "category_name": None,
                "variant_id": None,
                "variant_name": None,
            }

        name = str(test_case.get("name") or "")

        category_match = re.search(
            r"\b(CAT-\d{2})\b",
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
                category_match.group(1).upper()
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

    # --------------------------------------------------
    # OBSERVATION CLASSIFICATION
    # --------------------------------------------------

    @staticmethod
    def classify_observation(message, completed):
        """
        Classify the observation result separately from
        the assessment execution status.

        This classification uses the browser result message.
        It does not independently verify browser behavior.
        """

        details = str(message or "").lower()

        if (
            "invalid selection" in details
            or "no valid observation" in details
            or "inconclusive" in details
            or "manual review required" in details
        ):
            return "Inconclusive"

        if (
            "marker not observed" in details
            or "not observed" in details
            or "marker was not found" in details
            or "not reflected" in details
        ):
            return "Marker Not Observed"

        if (
            "marker observed" in details
            or "marker reflected" in details
            or "marker appeared" in details
        ):
            return "Marker Observed"

        if not completed:
            return "Not Recorded"

        if "observation completed" in details:
            return "Not Recorded"

        return "Not Recorded"

    # --------------------------------------------------
    # TARGET VALIDATION
    # --------------------------------------------------

    def validate_target(self):
        """Validate that the configured target is localhost."""

        try:
            self.target = normalize_local_target(self.target)

            print("[+] Target scope validated.")
            return True

        except ScopeError as exc:
            print(f"[-] Target validation failed: {exc}")
            return False

    # --------------------------------------------------
    # TARGET AVAILABILITY
    # --------------------------------------------------

    def check_target_availability(self):
        """
        Check whether the configured local testing page is reachable.

        Uses testing_config["page_path"] instead of checking
        only the application root.

        Proxies are disabled and redirects are restricted
        to the same local origin.
        """

        try:
            target = normalize_local_target(self.target)

            page_path = self.testing_config.get("page_path")

            if not isinstance(page_path, str) or not page_path.strip():
                print("[-] Testing page path is missing.")
                return False

            page_path = page_path.strip()
            page_parts = urlsplit(page_path)

            if (
                page_parts.scheme
                or page_parts.netloc
                or not page_parts.path.startswith("/")
                or page_parts.path.startswith("//")
                or "\\" in page_path
            ):
                print("[-] Invalid testing page path.")
                return False

            base_url = target.rstrip("/") + "/"

            testing_url = urljoin(
                base_url,
                page_path.lstrip("/")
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

            response = opener.open(
                request,
                timeout=5,
            )

            status_code = response.getcode()
            response.close()

            if 200 <= status_code < 400:
                print(
                    f"[+] Testing page is reachable "
                    f"(HTTP {status_code})."
                )
                return True

            print(
                f"[-] Testing page returned HTTP {status_code}."
            )
            return False

        except HTTPError as exc:
            print(
                f"[-] Testing page returned HTTP error: {exc.code}"
            )
            return False

        except URLError as exc:
            print(
                f"[-] Testing page connection failed: {exc.reason}"
            )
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

    # --------------------------------------------------
    # TEST CASE VALIDATION
    # --------------------------------------------------

    def validate_test_case(self, test_case):
        """
        Validate a test case and its harmless text marker.

        Only markers explicitly listed in ALLOWED_MARKERS
        are accepted.
        """

        if not isinstance(test_case, dict):
            print("[-] Invalid test case format.")
            return False

        required_fields = (
            "name",
            "value",
        )

        for field in required_fields:
            if field not in test_case:
                print(
                    f"[-] Test case is missing field: {field}"
                )
                return False

        marker = test_case["value"]

        if not isinstance(marker, str):
            print("[-] Test marker must be a string.")
            return False

        if marker not in ALLOWED_MARKERS:
            print(
                "[-] Invalid test marker. "
                "Only approved harmless markers are accepted."
            )
            return False

        return True

    # --------------------------------------------------
    # BROWSER LOGIN CONFIGURATION
    # --------------------------------------------------

    def configure_browser_login(self):
        """
        Ask whether authentication is required.

        Credentials are collected at runtime.
        They are not saved in assessment result logs.
        """

        print("\n" + "=" * 55)
        print("BROWSER AUTHENTICATION SETUP".center(55))
        print("=" * 55)

        answer = input(
            "\nDoes this application require login first? (yes/no): "
        ).strip().lower()

        if answer not in ("yes", "y"):
            return {
                "login_required": False,
                "login_path": "/login.php",
                "username": None,
                "password": None,
            }

        login_path = input(
            "\nLogin Page Path (default: /login.php): "
        ).strip()

        if not login_path:
            login_path = "/login.php"

        login_parts = urlsplit(login_path)

        if (
            not login_path.startswith("/")
            or login_path.startswith("//")
            or login_parts.scheme
            or login_parts.netloc
            or "\\" in login_path
            or "\x00" in login_path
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

    # --------------------------------------------------
    # BROWSER ASSESSMENT MODE
    # --------------------------------------------------

    def configure_browser_mode(self):
        """
        Configure Reflection Analysis as the only browser mode.

        The browser opens the configured testing page,
        locates the configured input and inserts a harmless marker.

        The operator is responsible for manual form submission
        and reviewing the returned page.
        """

        print("\n" + "=" * 55)
        print("BROWSER ASSESSMENT MODE".center(55))
        print("=" * 55)

        print("\nSelected Mode : Reflection Analysis")

        print("\nAssessment Process:")
        print("- Opens the configured testing page.")
        print("- Locates the configured input field.")
        print("- Inserts the harmless test marker.")
        print("- Allows manual form submission and review.")

        print("\nSecurity Notice:")
        print("- Chromium will remain visible.")
        print("- XSS-PG will not automatically submit the form.")
        print("- Only approved harmless markers are used.")
        print("- Reflection alone does not confirm XSS.")

        print("\n[+] Reflection Analysis selected.")

        return {
            "submit_marker": True,
            "submit_selector": None,
        }

    # --------------------------------------------------
    # CONFIGURE ASSESSMENT
    # --------------------------------------------------

    def configure_assessment(self):
        """
        Configure testing mode and optional authentication
        once before running the assessment.
        """

        if not self.testing_config.get("page_path"):
            print("[-] Testing page path is not configured.")
            return False

        if not self.testing_config.get("input_selector"):
            print("[-] Input selector is not configured.")
            return False

        mode_config = self.configure_browser_mode()

        if mode_config is None:
            print("[-] Assessment configuration cancelled.")
            return False

        login_config = self.configure_browser_login()

        if login_config is None:
            print("[-] Authentication configuration failed.")
            return False

        self.mode_config = mode_config
        self.login_config = login_config

        print("\n[+] Assessment configuration completed.")

        return True

    # --------------------------------------------------
    # CLEAR CREDENTIALS
    # --------------------------------------------------

    def clear_credentials(self):
        """
        Clear credential references after the assessment.

        This does not guarantee that immutable Python strings
        are physically erased from memory.
        """

        if self.login_config is not None:
            self.login_config["username"] = None
            self.login_config["password"] = None

        self.login_config = None

        print("[*] Authentication credential references cleared.")

    # --------------------------------------------------
    # RESULT LOGGING
    # --------------------------------------------------

    def _record(
        self,
        test_case,
        status,
        details,
        assessment_mode=None,
        observation_status=None,
    ):
        """
        Save assessment results without credentials.

        Includes category, variant and session metadata.
        """

        try:
            if isinstance(test_case, dict):
                test_name = test_case.get(
                    "name",
                    "Unknown Test Case",
                )
            else:
                test_name = str(test_case)

            metadata = self.get_test_metadata(test_case)

            testing_page = self.testing_config.get("page_path")
            input_selector = self.testing_config.get("input_selector")

            log_path = save_result(
                target=self.target,
                test_case=test_name,
                status=status,
                details=details,
                assessment_mode=assessment_mode,
                testing_page=testing_page,
                input_selector=input_selector,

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

    # --------------------------------------------------
    # RUN MULTIPLE ASSESSMENTS
    # --------------------------------------------------

    def run_assessments(self, test_cases=None):
        """
        Run multiple test cases using one browser session.

        The browser is opened once.
        Authentication is performed once.
        The same browser session is reused for all test cases.

        All records share one session ID.
        """

        if test_cases is None:
            test_cases = self.test_cases

        self.create_session_id()

        print("\n" + "=" * 55)
        print("XSS-PG AUTOMATED ASSESSMENT".center(55))
        print("=" * 55)
        print(f"[+] Assessment Session ID: {self.session_id}")

        # Validate target.
        if not self.validate_target():
            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Target validation failed.",
                )

            self.clear_credentials()
            return []

        # Validate testing configuration.
        page_path = self.testing_config.get("page_path")
        input_selector = self.testing_config.get("input_selector")

        if not page_path or not input_selector:
            print("[-] Testing page configuration is missing.")

            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Testing page or input selector was not configured.",
                )

            self.clear_credentials()
            return []

        # Check assessment mode.
        if self.mode_config is None:
            print("[-] Assessment mode has not been configured.")

            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Assessment mode configuration is missing.",
                )

            self.clear_credentials()
            return []

        # Check authentication configuration.
        if self.login_config is None:
            print("[-] Authentication configuration is missing.")

            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Authentication configuration is missing.",
                )

            self.clear_credentials()
            return []

        # Check testing page availability.
        if not self.check_target_availability():
            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Testing page is not reachable.",
                )

            self.clear_credentials()
            return []

        # Validate test cases before opening the browser.
        valid_test_cases = []

        for test_case in test_cases:
            if self.validate_test_case(test_case):
                valid_test_cases.append(test_case)
            else:
                self._record(
                    test_case,
                    "Failed",
                    "Test case validation failed.",
                )

        if not valid_test_cases:
            print("[-] No valid test cases to assess.")
            self.clear_credentials()
            return []

        # Determine assessment mode.
        manual_review = self.mode_config["submit_marker"]

        mode_name = (
            "Reflection Analysis"
            if manual_review
            else "Input Observation"
        )

        print(f"\n[+] Assessment mode: {mode_name}")
        print(f"[+] Target: {self.target}")
        print(f"[+] Testing page: {page_path}")
        print(f"[+] Input selector: {input_selector}")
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
                timeout_ms=5000,
            ) as browser_session:

                print("\n[+] Browser session started.")

                if login["login_required"]:
                    print(
                        "[+] Authentication was configured "
                        "for this browser session."
                    )

                # Reuse one browser session for all test cases.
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
                        browser_result = browser_session.observe_marker(
                            page_path=page_path,
                            input_selector=input_selector,
                            marker=test_case["value"],
                            manual_review=manual_review,
                        )

                        print("\n--- Browser Assessment Result ---")
                        print(browser_result.message)

                        if browser_result.completed:
                            status = "Completed"
                        else:
                            status = "Failed"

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

            # Record failures for test cases not yet processed.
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

    # --------------------------------------------------
    # RUN ONE ASSESSMENT
    # --------------------------------------------------

    def run_assessment(self, test_case):
        """
        Compatibility method for running one test case.

        For multiple test cases, call run_assessments()
        once instead of calling this method in a loop.
        """

        results = self.run_assessments([test_case])

        if results:
            return results[0]

        return None
