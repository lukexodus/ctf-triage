#!/usr/bin/env python3
# tests/test_extract.py
# Verification suite for lib/decode_chain.py's --extract token-extraction
# behavior and its underlying decode_chain() function.
#
# This replaces a prior 4-line scratch snippet that shared the identical
# rb'\S{16,}' regex and set(re.findall(...)) pattern used inline by
# decode_chain.py's --extract mode (see decode_chain.py's token-extraction
# loop), but asserted nothing — it only printed a Python set to stdout.
#
# Uses unittest (stdlib) rather than pytest, matching the rest of this
# repo's Python test/benchmark files (generate_fixtures.py,
# benchmark_vigenere.py), none of which depend on a third-party test
# framework — see requirements.txt, which lists only Pillow and angr.

import os
import re
import sys
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.append(os.path.join(PROJECT_ROOT, "lib"))

import decode_chain  # noqa: E402  (path must be extended before this import)


class TestLongTokenExtraction(unittest.TestCase):
    """
    Covers the rb'\\S{16,}' / set(re.findall(...)) pattern that
    decode_chain.py's --extract mode uses to pull individual long tokens
    out of a larger blob of tool output, so each token can be tried
    through decode_chain() independently of the surrounding text.
    """

    def test_extracts_long_token_from_surrounding_text(self):
        text = b"Tool output with encoded flag:\nResult: ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0=\n"
        tokens = set(re.findall(rb"\S{16,}", text))
        self.assertIn(b"ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0=", tokens)

    def test_does_not_extract_short_tokens(self):
        # Nothing in this line reaches the 16-char minimum, so the token
        # set must come back empty — this is the boundary the regex is
        # actually drawing, and it's worth asserting explicitly rather
        # than only testing the positive case.
        text = b"short bits here ok go now"
        tokens = set(re.findall(rb"\S{16,}", text))
        self.assertEqual(tokens, set())

    def test_deduplicates_repeated_tokens(self):
        # set(...) is doing real work here, not just an incidental type:
        # decode_chain.py relies on it to avoid re-running decode_chain()
        # on the same token twice when it appears more than once in a
        # tool's output (e.g. the same encoded value echoed in both a
        # request and a response log line).
        text = b"ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0= ... ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0="
        tokens = set(re.findall(rb"\S{16,}", text))
        self.assertEqual(tokens, {b"ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0="})


class TestDecodeChainOnExtractedToken(unittest.TestCase):
    """
    Covers what --extract mode actually does with a token once it's been
    pulled out: hand it to decode_chain() and see whether a flag-shaped
    result comes out the other end. This is the behavior the original
    scratch file's sample data (a base64-encoded flag) was informally
    probing without ever asserting on the result.
    """

    def test_base64_flag_token_decodes_correctly(self):
        text = b"Tool output with encoded flag:\nResult: ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0=\n"
        tokens = set(re.findall(rb"\S{16,}", text))
        self.assertEqual(len(tokens), 1)
        token = next(iter(tokens))

        decoded, chain = decode_chain.decode_chain(token)

        self.assertEqual(decoded, b"flag{base64_caught_002}")
        self.assertEqual(chain, ["base64"])

    def test_non_encoded_token_is_left_unchanged(self):
        # A long token that isn't actually encoded in any way
        # decode_chain.py knows how to reverse should come back exactly
        # as it went in, with an empty chain — this is the "nothing
        # decoded" contract stated in decode_chain()'s own docstring.
        token = b"just_a_plain_identifier_no_encoding_here"
        decoded, chain = decode_chain.decode_chain(token)

        self.assertEqual(decoded, token)
        self.assertEqual(chain, [])


if __name__ == "__main__":
    unittest.main()
