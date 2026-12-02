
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

Security:
- Only authorized localhost targets are permitted.
- Only harmless text markers are accepted.
- Testing form submission is not automated.
- Reflection review requires operator interaction.
- Credentials are not written to result logs.
"""

import re

from urllib.request import (
    Request,
    build_opener,
    HTTPRedirectHandler,
    ProxyHandler,
)

from urllib.error import URLError, HTTPError
from urllib.parse import urljoin, urlsplit
from getpass import getpass

try:
    from .security import ScopeError, normalize_local_target
    from .browser_test import BrowserAssessmentSession
    from .results_log import save_result

except ImportError:
    from security import ScopeError, normalize_local_target
    from browser_test import BrowserAssessmentSession
    from results_log import save_result


# --------------------------------------------------
# SAME-ORIGIN REDIRECT PROTECTION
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
    # TESTING PAGE AVAILABILITY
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

            # Get the configured testing page path.
            page_path = self.testing_config.get("page_path")

            if not isinstance(page_path, str) or not page_path.strip():
                print("[-] Testing page path is missing.")
                return False

            page_path = page_path.strip()

            # Validate that the page path is local.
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

            # Build the full testing page URL.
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
        """Validate a test case and its harmless text marker."""

        if not isinstance(test_case, dict):
            print("[-] Invalid test case format.")
            return False

        required_fields = (
            "name",
            "description",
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

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", marker):
            print(
                "[-] Invalid marker. Use only letters, numbers, "
                "underscores and hyphens (maximum 200 characters)."
            )
            return False

        return True

    # --------------------------------------------------
    # OPTIONAL BROWSER LOGIN
    # --------------------------------------------------

    def configure_browser_login(self):
        """
        Ask whether authentication is required.

        Credentials are collected at runtime.
        They are not saved in assessment result logs.
        """

        print("\n--- Browser Authentication Configuration ---")

        answer = input(
            "Does this application require login first? (yes/no): "
        ).strip().lower()

        if answer not in ("yes", "y"):
            return {
                "login_required": False,
                "login_path": "/login.php",
                "username": None,
                "password": None,
            }

        login_path = input(
            "Login page path (default: /login.php): "
        ).strip()

        if not login_path:
            login_path = "/login.php"

        # Only accept a local path, not an external URL.
        if (
            not login_path.startswith("/")
            or login_path.startswith("//")
            or "://" in login_path
            or "\\" in login_path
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
    # BROWSER TEST MODE
    # --------------------------------------------------

    def configure_browser_mode(self):
        """
        Configure the browser assessment mode.

        Input Observation:
            Places a harmless marker into the configured input.
            Does not submit the testing form.

        Reflection Analysis:
            Allows the operator to manually submit the marker
            and review the returned page.
        """

        print("\n--- Browser Assessment Mode ---")

        print(
            "1. Input Observation "
            "(does not submit the testing form)"
        )

        print(
            "2. Reflection Analysis "
            "(manual marker submission and review)"
        )

        choice = input(
            "Choose assessment mode (1/2): "
        ).strip()

        if choice == "1":
            print("[+] Input Observation selected.")

            return {
                "submit_marker": False,
                "submit_selector": None,
            }

        if choice == "2":
            print("\n[!] Reflection Analysis selected.")

            print(
                "[!] Chromium will remain visible."
            )

            print(
                "[!] You must submit the harmless marker manually."
            )

            print(
                "[!] XSS-PG will not automatically click "
                "the testing form's submit button."
            )

            confirmation = input(
                "Confirm that you are authorized to perform "
                "this local test? (yes/no): "
            ).strip().lower()

            if confirmation not in ("yes", "y"):
                print("[-] Assessment cancelled.")
                return None

            return {
                "submit_marker": True,
                "submit_selector": None,
            }

        print("[-] Invalid assessment mode.")
        return None

    # --------------------------------------------------
    # CONFIGURE COMPLETE ASSESSMENT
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
    # RESULT RECORDING
    # --------------------------------------------------

    def _record(
        self,
        test_case,
        status,
        details,
        assessment_mode=None,
    ):
        """
        Save assessment results without credentials.

        Also records the testing page and input selector
        used during the assessment.
        """

        try:
            if isinstance(test_case, dict):
                test_name = test_case.get(
                    "name",
                    "Unknown Test Case",
                )
            else:
                test_name = str(test_case)

            # Retrieve the configured testing information.
            testing_page = self.testing_config.get(
                "page_path"
            )

            input_selector = self.testing_config.get(
                "input_selector"
            )

            # Save the result and its testing configuration.
            log_path = save_result(
                target=self.target,
                test_case=test_name,
                status=status,
                details=details,
                assessment_mode=assessment_mode,
                testing_page=testing_page,
                input_selector=input_selector,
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
    # RUN ALL TEST CASES IN ONE BROWSER SESSION
    # --------------------------------------------------

    def run_assessments(self, test_cases=None):
        """
        Run multiple test cases using one browser session.

        The browser is opened once.
        Authentication is performed once.
        The same browser session is reused for all test cases.
        """

        if test_cases is None:
            test_cases = self.test_cases

        print("\n========== XSS-PG AUTOMATED ASSESSMENT ==========")

        # Step 1: Validate target.
        if not self.validate_target():
            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Target validation failed.",
                )

            self.clear_credentials()
            return []

        # Step 2: Validate testing configuration.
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

        # Step 3: Check assessment mode.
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

        # Step 4: Check authentication configuration.
        if self.login_config is None:
            print("[-] Authentication configuration is missing.")

            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Authentication configuration is missing.",
                )

            return []

        # Step 5: Check the configured testing page.
        if not self.check_target_availability():
            for test_case in test_cases:
                self._record(
                    test_case,
                    "Failed",
                    "Testing page is not reachable.",
                )

            self.clear_credentials()
            return []

        # Step 6: Validate test cases before opening browser.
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

        # Step 7: Determine assessment mode.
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

        # Step 8: Create ONE browser session for all test cases.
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

                # Step 9: Process all test cases in the same session.
                for index, test_case in enumerate(
                    valid_test_cases,
                    start=1,
                ):
                    print(
                        f"\n========== TEST CASE "
                        f"{index}/{len(valid_test_cases)} =========="
                    )

                    print(
                        f"[+] Test case: {test_case['name']}"
                    )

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

                        self._record(
                            test_case,
                            status,
                            browser_result.message,
                            assessment_mode=mode_name,
                        )

                        results.append(browser_result)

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
                        )

                        results.append(None)

        except Exception as exc:
            error_message = (
                f"Browser session failed: "
                f"{type(exc).__name__}: {exc}"
            )

            print(f"[-] {error_message}")

            # Record failures for test cases that did not
            # produce a result before the browser session failed.
            completed_count = len(results)

            for test_case in valid_test_cases[completed_count:]:
                self._record(
                    test_case,
                    "Failed",
                    error_message,
                    assessment_mode=mode_name,
                )

        finally:
            # Step 10: Clear credential references.
            self.clear_credentials()

        print("\n========== ASSESSMENT FINISHED ==========")
        print("[+] Browser assessment session closed.")

        return results

    # --------------------------------------------------
    # SINGLE TEST CASE COMPATIBILITY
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
