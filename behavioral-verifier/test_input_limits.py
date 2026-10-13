import unittest

import main
from pydantic import ValidationError


class InputLimitTests(unittest.TestCase):
    def test_conversation_over_max_chars_is_rejected(self):
        long_input = "x" * (main.MAX_INPUT_CHARS * 2)
        with self.assertRaises(ValidationError):
            main.VerifyRequest(conversation=long_input)


if __name__ == "__main__":
    unittest.main()
