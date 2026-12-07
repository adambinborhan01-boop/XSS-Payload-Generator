import unittest

from xsspg.security import is_yes_response


class YesNoResponseTests(unittest.TestCase):
    def test_accepts_yes_and_y_case_insensitively(self):
        for answer in ("yes", "YES", "y", "Y", "  y  "):
            with self.subTest(answer=answer):
                self.assertTrue(is_yes_response(answer))

    def test_n_and_no_are_false(self):
        for answer in ("no", "NO", "n", "N"):
            with self.subTest(answer=answer):
                self.assertFalse(is_yes_response(answer))


if __name__ == "__main__":
    unittest.main()
