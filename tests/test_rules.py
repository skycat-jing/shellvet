import unittest

from shellvet.rules import RULE_IDS, RULE_SEVERITY, analyse_script

HEADER = "#!/bin/bash\nset -euo pipefail\n"


def rules_for(body, header=HEADER):
    return [f.rule for f in analyse_script(header + body, "s.sh")]


class StrictModeTests(unittest.TestCase):
    def test_missing_shebang(self):
        found = [f.rule for f in analyse_script("echo hi\n", "s.sh")]
        self.assertIn("missing-shebang", found)

    def test_missing_errexit(self):
        found = rules_for("echo hi\n", header="#!/bin/bash\nset -uo pipefail\n")
        self.assertIn("missing-errexit", found)

    def test_missing_nounset(self):
        found = rules_for("echo hi\n", header="#!/bin/bash\nset -eo pipefail\n")
        self.assertIn("missing-nounset", found)

    def test_missing_pipefail(self):
        found = rules_for("echo hi\n", header="#!/bin/bash\nset -eu\n")
        self.assertIn("missing-pipefail", found)

    def test_long_form_set_options(self):
        found = rules_for("echo hi\n", header="#!/bin/bash\nset -o errexit -o nounset -o pipefail\n")
        self.assertEqual(found, [])

    def test_clean_script_has_no_findings(self):
        self.assertEqual(rules_for('echo "hello"\n'), [])


class DownloadTests(unittest.TestCase):
    def test_curl_pipe_bash(self):
        self.assertIn("curl-pipe-shell", rules_for("curl -fsSL https://x/i.sh | bash\n"))

    def test_curl_pipe_sudo_sh(self):
        self.assertIn("curl-pipe-shell", rules_for("curl https://x/i.sh | sudo sh\n"))

    def test_curl_to_file_is_fine(self):
        self.assertNotIn("curl-pipe-shell", rules_for("curl -o i.sh https://x/i.sh\n"))

    def test_wget_pipe_sh(self):
        self.assertIn("wget-pipe-shell", rules_for("wget -qO- https://x/i.sh | sh\n"))

    def test_process_substitution(self):
        self.assertIn(
            "process-substitution-shell", rules_for("bash <(curl -s https://x/i.sh)\n")
        )

    def test_curl_insecure(self):
        self.assertIn("curl-insecure", rules_for("curl -k https://x\n"))
        self.assertIn("curl-insecure", rules_for("curl --insecure https://x\n"))

    def test_wget_no_check_certificate(self):
        self.assertIn("wget-no-check-certificate", rules_for("wget --no-check-certificate https://x\n"))


class EvalAndSecretTests(unittest.TestCase):
    def test_eval(self):
        self.assertIn("eval-usage", rules_for('eval "$1"\n'))

    def test_hardcoded_secret(self):
        self.assertIn("hardcoded-secret", rules_for('API_TOKEN="abc123def456"\n'))

    def test_exported_secret(self):
        self.assertIn("hardcoded-secret", rules_for("export DB_PASSWORD=hunter2xyz\n"))

    def test_secret_from_variable_is_fine(self):
        self.assertNotIn("hardcoded-secret", rules_for('API_TOKEN="$VAULT_TOKEN"\n'))

    def test_placeholder_is_fine(self):
        self.assertNotIn("hardcoded-secret", rules_for('API_TOKEN="changeme"\n'))

    def test_secret_not_leaked_in_snippet(self):
        findings = analyse_script(HEADER + 'API_TOKEN="abc123def456"\n', "s.sh")
        hit = [f for f in findings if f.rule == "hardcoded-secret"][0]
        self.assertNotIn("abc123def456", hit.snippet)

    def test_set_x(self):
        self.assertIn("set-x-in-script", rules_for("set -x\necho hi\n"))


class FilesystemTests(unittest.TestCase):
    def test_rm_rf_unquoted_var(self):
        self.assertIn("rm-rf-unquoted", rules_for("rm -rf $DIR/tmp\n"))

    def test_rm_rf_quoted_var_is_fine(self):
        found = rules_for('rm -rf "$DIR/tmp"\n')
        self.assertNotIn("rm-rf-unquoted", found)

    def test_rm_rf_root(self):
        self.assertIn("rm-rf-root", rules_for("rm -rf /\n"))

    def test_rm_rf_home(self):
        self.assertIn("rm-rf-root", rules_for("rm -rf ~\n"))

    def test_rm_rf_empty_var_slash(self):
        found = rules_for("rm -rf $TMPDIR/\n")
        self.assertIn("rm-rf-empty-var", found)

    def test_rm_file_is_fine(self):
        self.assertNotIn("rm-rf-unquoted", rules_for("rm file.txt\n"))

    def test_chmod_777(self):
        self.assertIn("chmod-777", rules_for("chmod 777 /srv/logs\n"))

    def test_chmod_755_is_fine(self):
        self.assertNotIn("chmod-777", rules_for("chmod 755 /srv/logs\n"))

    def test_insecure_temp_file(self):
        self.assertIn("insecure-temp-file", rules_for("echo x > /tmp/out.txt\n"))

    def test_mktemp_is_fine(self):
        self.assertNotIn("insecure-temp-file", rules_for('f="$(mktemp)"\necho x > "$f"\n'))

    def test_cd_without_check(self):
        self.assertIn("cd-without-check", rules_for("cd /srv/app\n"))

    def test_cd_with_or_exit_is_fine(self):
        self.assertNotIn("cd-without-check", rules_for("cd /srv/app || exit 1\n"))


class QuotingTests(unittest.TestCase):
    def test_unquoted_variable(self):
        self.assertIn("unquoted-variable", rules_for("echo $HOME_DIR\n"))

    def test_quoted_variable_is_fine(self):
        self.assertNotIn("unquoted-variable", rules_for('echo "$HOME_DIR"\n'))

    def test_positional_args_are_fine(self):
        self.assertNotIn("unquoted-variable", rules_for('echo "$1"\n'))

    def test_backticks(self):
        self.assertIn("backtick-substitution", rules_for("x=`ls`\n"))

    def test_dollar_paren_is_fine(self):
        self.assertNotIn("backtick-substitution", rules_for('x="$(ls)"\n'))

    def test_every_rule_has_a_severity(self):
        self.assertEqual(set(RULE_SEVERITY), set(RULE_IDS))


if __name__ == "__main__":
    unittest.main()
