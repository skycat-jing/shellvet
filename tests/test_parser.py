import unittest

from shellvet.parser import first_word, join_continuations, mask_quoted, split_commands, strip_comment


class CommentTests(unittest.TestCase):
    def test_hash_in_code_is_comment(self):
        self.assertEqual(strip_comment("echo hi # there"), "echo hi")

    def test_hash_inside_quotes_is_kept(self):
        self.assertEqual(strip_comment("echo '# not a comment'"), "echo '# not a comment'")

    def test_hash_without_space_is_kept(self):
        self.assertEqual(strip_comment("echo a#b"), "echo a#b")

    def test_escaped_hash(self):
        self.assertEqual(strip_comment("echo \\# hash"), "echo \\# hash")


class ContinuationTests(unittest.TestCase):
    def test_backslash_joins_lines(self):
        lines = join_continuations("curl \\\n  -sS \\\n  https://example.com\n")
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].number, 1)
        self.assertIn("https://example.com", lines[0].text)

    def test_plain_lines_keep_numbers(self):
        lines = join_continuations("a\nb\nc\n")
        self.assertEqual([l.number for l in lines], [1, 2, 3])

    def test_comment_lines_are_empty(self):
        lines = join_continuations("# comment\n\necho hi\n")
        self.assertEqual(lines[2].text, "echo hi")


class SplitTests(unittest.TestCase):
    def test_semicolon(self):
        self.assertEqual(split_commands("a; b"), ["a", "b"])

    def test_and_or(self):
        self.assertEqual(split_commands("cd /x && ls || exit"), ["cd /x", "ls", "exit"])

    def test_pipe(self):
        self.assertEqual(split_commands("curl x | bash"), ["curl x", "bash"])

    def test_quoted_separator(self):
        self.assertEqual(split_commands("echo 'a;b'"), ["echo 'a;b'"])

    def test_double_quoted_pipe(self):
        self.assertEqual(split_commands('echo "a|b"'), ['echo "a|b"'])

    def test_comment_stripped_first(self):
        self.assertEqual(split_commands(strip_comment("a; b # c; d")), ["a", "b"])


class MaskTests(unittest.TestCase):
    def test_single_quotes_are_masked(self):
        masked = mask_quoted("echo 'hello world'")
        self.assertEqual(len(masked), len("echo 'hello world'"))
        self.assertNotIn("hello", masked)

    def test_double_quotes_keep_variables(self):
        self.assertIn("$HOME", mask_quoted('echo "$HOME"'))

    def test_backslash_in_double_quotes(self):
        self.assertNotIn("\\", mask_quoted('echo "a\\"b"').replace('"', ""))


class FirstWordTests(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(first_word("ls -l"), "ls")

    def test_sudo(self):
        self.assertEqual(first_word("sudo apt-get install x"), "apt-get")

    def test_env(self):
        self.assertEqual(first_word("env FOO=1 python x.py"), "python")


if __name__ == "__main__":
    unittest.main()
