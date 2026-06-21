"""QLens / Scripts / Unit tests for the shared dotenv reader."""

from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
from envfile import read_env


class EnvFileTests(unittest.TestCase):
    """Verify ``read_env`` matches dotenvy's basic parsing and validation rules."""

    def _read_text(self, content):
        """Write ``content`` to a temporary file and parse it with ``read_env``."""
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "sample.env"
            path.write_text(content, encoding="utf-8")
            return read_env(path)

    def test_comments_blanks_export_and_whitespace(self):
        """Skip comments and blank lines, strip ``export ``, and trim unquoted whitespace."""
        parsed = self._read_text(
            "\n"
            "  # full line comment\n"
            "KEY=value\n"
            "export EXPORTED =  padded value   # inline comment\n"
            "EMPTY=\n"
            "HASH_IN_WORD=abc#def\n"
            "DOTTED.KEY-1=ok\n"
        )
        self.assertEqual(
            parsed,
            {
                "KEY": "value",
                "EXPORTED": "padded value",
                "EMPTY": "",
                "HASH_IN_WORD": "abc#def",
                "DOTTED.KEY-1": "ok",
            },
        )

    def test_quoted_values_and_escapes(self):
        """Support single-quoted literals and double-quoted escape sequences."""
        parsed = self._read_text(
            'DOUBLE="line1\\nline2\\t\\"quoted\\"\\\\end" # trailing comment\n'
            "SINGLE='literal\\n#notcomment'\n"
            'EMPTY_DOUBLE=""\n'
            "EMPTY_SINGLE=''\n"
            'EQUALS="a=b=c"\n'
        )
        self.assertEqual(
            parsed,
            {
                "DOUBLE": 'line1\nline2\t"quoted"\\end',
                "SINGLE": "literal\\n#notcomment",
                "EMPTY_DOUBLE": "",
                "EMPTY_SINGLE": "",
                "EQUALS": "a=b=c",
            },
        )

    def test_rejects_malformed_lines_and_duplicates(self):
        """Raise ``ValueError`` for missing ``=``, bad keys, duplicates, and bad quotes."""
        cases = (
            "MISSING_EQUALS\n",
            "1INVALID=value\n",
            "=value\n",
            "DUP=1\nDUP=2\n",
            'UNCLOSED="abc\n',
            "UNCLOSED_SINGLE='abc\n",
            'TRAILING="abc" extra\n',
            'DANGLING="abc\\\n',
        )
        for sample in cases:
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                self._read_text(sample)

    def test_parses_repository_env_files(self):
        """Load the checked-in repository ``.env`` files cleanly."""
        root = Path(__file__).resolve().parents[1]
        builder = read_env(root / "scripts/builder.env")
        worktree = read_env(root / "scripts/worktree.env")
        self.assertIn("NEXTEST_VERSION", builder)
        self.assertIn("DENY_VERSION", builder)
        self.assertIn("PROJECT_PREFIX", worktree)


if __name__ == "__main__":
    unittest.main()
