"""Check the public copy before packaging. This test never invokes GitHub."""
from pathlib import Path
import unittest

from scripts.release_channel import validate_release_text


class ReleaseCopy(unittest.TestCase):
    def test_guard_rejects_restricted_terms(self):
        for term in ("\u516c\u53f8", "\u56fd\u5185"):
            with self.assertRaises(ValueError):
                validate_release_text("更新 " + term)

    def test_release_and_ui(self):
        root = Path(__file__).resolve().parents[1]
        for folder, patterns in (("desktop", ("*.js","*.html")), ("src",("*.py",)),
                                 ("native/ios",("*.swift",)), ("scripts", ("release_channel.py",))):
            for pattern in patterns:
                for path in (root / folder).rglob(pattern):
                    with self.subTest(file=path):
                        validate_release_text(path.read_text("utf8"))
