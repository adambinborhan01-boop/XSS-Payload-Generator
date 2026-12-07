import unittest

from xsspg.assessment_manager import AssessmentManager
from xsspg.browser_test import _fill_input_fields


class FakeLocator:
    def __init__(self, selector, filled_values):
        self.selector = selector
        self.filled_values = filled_values
        self.first = self

    def wait_for(self, state, timeout):
        return None

    def count(self):
        return 1

    def is_visible(self):
        return True

    def is_enabled(self):
        return True

    def fill(self, value):
        self.filled_values.append((self.selector, value))


class FakePage:
    def __init__(self):
        self.filled_values = []

    def locator(self, selector):
        return FakeLocator(selector, self.filled_values)


class MultiInputConfigTests(unittest.TestCase):
    def test_fill_configured_inputs_uses_same_value_for_each_selector(self):
        page = FakePage()
        selectors = [
            "input[name='firstname']",
            "input[name='lastname']",
        ]

        fields = _fill_input_fields(
            page,
            selectors,
            "XSSPG_REFLECT_TEST_001",
            "Input field",
            1000,
        )

        self.assertEqual(len(fields), 2)
        self.assertEqual(
            page.filled_values,
            [
                ("input[name='firstname']", "XSSPG_REFLECT_TEST_001"),
                ("input[name='lastname']", "XSSPG_REFLECT_TEST_001"),
            ],
        )

    def test_testing_configuration_accepts_optional_second_input(self):
        manager = AssessmentManager(
            target="http://127.0.0.1:8080",
            test_cases=[],
            testing_config={
                "page_path": "/xss/",
                "input_selector": "input[name='firstname']",
                "additional_input_selectors": [
                    "input[name='lastname']",
                ],
            },
        )

        self.assertTrue(manager.validate_testing_configuration())

    def test_testing_configuration_rejects_invalid_additional_input(self):
        manager = AssessmentManager(
            target="http://127.0.0.1:8080",
            test_cases=[],
            testing_config={
                "page_path": "/xss/",
                "input_selector": "input[name='firstname']",
                "additional_input_selectors": [""],
            },
        )

        self.assertFalse(manager.validate_testing_configuration())


if __name__ == "__main__":
    unittest.main()
