import unittest

import main


class InputLimitTests(unittest.TestCase):
    def test_conversation_is_truncated_to_max_chars(self):
        long_input = "x" * (main.MAX_INPUT_CHARS * 2)
        req = main.VerifyRequest(conversation=long_input)

        main.verify(req)

        self.assertEqual(len(req.conversation), main.MAX_INPUT_CHARS)


if __name__ == "__main__":
    unittest.main()
