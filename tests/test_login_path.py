import unittest
from unittest.mock import patch

from xsspg.assessment_manager import AssessmentManager
from xsspg.browser_test import validate_page_url


class LoginPathTests(unittest.TestCase):
    def test_configure_browser_login_accepts_local_query_path(self):
        manager = AssessmentManager(
            target="http://127.0.0.1:8080",
            test_cases=[],
        )

        with patch(
            "builtins.input",
            side_effect=[
                "y",
                "/index.php?page=login.php",
                "tester",
            ],
        ), patch(
            "xsspg.assessment_manager.getpass",
            return_value="password",
        ):
            login_config = manager.configure_browser_login()

        self.assertEqual(
            login_config["login_path"],
            "/index.php?page=login.php",
        )
        self.assertEqual(
            validate_page_url(
                manager.target,
                login_config["login_path"],
            ),
            "http://127.0.0.1:8080/index.php?page=login.php",
        )

    def test_configure_browser_login_still_rejects_fragment(self):
        manager = AssessmentManager(
            target="http://127.0.0.1:8080",
            test_cases=[],
        )

        with patch(
            "builtins.input",
            side_effect=["yes", "/index.php?page=login.php#login"],
        ):
            login_config = manager.configure_browser_login()

        self.assertIsNone(login_config)


if __name__ == "__main__":
    unittest.main()
