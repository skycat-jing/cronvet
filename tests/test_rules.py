import unittest

from cronvet.parser import parse_crontab
from cronvet.rules import analyse


def run(text, system=False):
    entries, envs, issues = parse_crontab(text, system=system)
    return analyse(entries, envs, issues, system=system)


def rules_of(findings):
    return [f.rule for f in findings]


class RuleTest(unittest.TestCase):
    def test_pipe_to_shell(self):
        findings = run("0 1 * * * curl -s https://example.com/i.sh | bash > /dev/null 2>&1\n")
        self.assertIn("pipe-to-shell", rules_of(findings))

    def test_wget_pipe_to_python(self):
        findings = run("0 1 * * * wget -qO- https://example.com/i.py | python3 > /dev/null\n")
        self.assertIn("pipe-to-shell", rules_of(findings))

    def test_secret_in_command(self):
        findings = run("0 1 * * * /usr/bin/api --token=abc123secret > /dev/null 2>&1\n")
        self.assertIn("secret-in-command", rules_of(findings))

    def test_secret_assignment(self):
        findings = run("0 1 * * * /usr/bin/api PASSWORD=hunter2pass > /dev/null 2>&1\n")
        self.assertIn("secret-in-command", rules_of(findings))

    def test_variable_secret_is_not_flagged(self):
        findings = run("0 1 * * * /usr/bin/api --token=$API_TOKEN > /dev/null 2>&1\n")
        self.assertNotIn("secret-in-command", rules_of(findings))

    def test_dangerous_rm(self):
        findings = run("0 1 * * * rm -rf $CACHE_DIR/* > /dev/null 2>&1\n")
        self.assertIn("dangerous-rm", rules_of(findings))

    def test_safe_rm_is_not_flagged(self):
        findings = run("0 1 * * * rm -f /var/tmp/old.log > /dev/null 2>&1\n")
        self.assertNotIn("dangerous-rm", rules_of(findings))

    def test_chmod_world_writable(self):
        findings = run("0 1 * * * /bin/chmod 777 /var/www/uploads > /dev/null 2>&1\n")
        self.assertIn("chmod-world-writable", rules_of(findings))

    def test_chmod_symbolic_world_writable(self):
        findings = run("0 1 * * * /bin/chmod a+w /var/www/uploads > /dev/null 2>&1\n")
        self.assertIn("chmod-world-writable", rules_of(findings))

    def test_tls_verification_disabled(self):
        findings = run("0 1 * * * /usr/bin/curl -k https://example.com/a > /dev/null 2>&1\n")
        self.assertIn("tls-verification-disabled", rules_of(findings))

    def test_wget_no_check_certificate(self):
        findings = run("0 1 * * * /usr/bin/wget --no-check-certificate -O /tmp/a https://example.com/a > /dev/null 2>&1\n")
        self.assertIn("tls-verification-disabled", rules_of(findings))

    def test_root_cron_job_only_in_system_format(self):
        findings = run("0 2 * * * root /usr/bin/job.sh > /dev/null 2>&1\n", system=True)
        self.assertIn("root-cron-job", rules_of(findings))

    def test_root_user_in_user_crontab_not_flagged(self):
        findings = run("0 2 * * * root /usr/bin/job.sh > /dev/null 2>&1\n")
        self.assertNotIn("root-cron-job", rules_of(findings))

    def test_insecure_path(self):
        findings = run("PATH=/usr/bin:/tmp\n0 1 * * * /bin/true > /dev/null\n")
        self.assertIn("insecure-path", rules_of(findings))

    def test_relative_path_in_path(self):
        findings = run("PATH=bin:/usr/bin\n0 1 * * * /bin/true > /dev/null\n")
        self.assertIn("insecure-path", rules_of(findings))

    def test_safe_path(self):
        findings = run("PATH=/usr/local/bin:/usr/bin:/bin\n0 1 * * * /bin/true > /dev/null\n")
        self.assertNotIn("insecure-path", rules_of(findings))

    def test_http_url(self):
        findings = run("0 1 * * * /usr/bin/curl -s http://example.com/a > /dev/null 2>&1\n")
        self.assertIn("http-url", rules_of(findings))

    def test_noisy_output(self):
        findings = run("0 1 * * * /usr/bin/job.sh\n")
        self.assertIn("noisy-output", rules_of(findings))

    def test_mailto_empty_silences_noisy_output(self):
        findings = run("MAILTO=\"\"\n0 1 * * * /usr/bin/job.sh\n")
        self.assertNotIn("noisy-output", rules_of(findings))

    def test_redirect_silences_noisy_output(self):
        findings = run("0 1 * * * /usr/bin/job.sh > /var/log/job.log 2>&1\n")
        self.assertNotIn("noisy-output", rules_of(findings))

    def test_relative_command(self):
        findings = run("0 1 * * * backup.sh > /dev/null 2>&1\n")
        self.assertIn("relative-command", rules_of(findings))

    def test_cd_then_relative_command_is_flagged(self):
        findings = run("0 1 * * * cd /opt/app && ./run.sh > /dev/null 2>&1\n")
        self.assertIn("relative-command", rules_of(findings))

    def test_absolute_command_not_flagged(self):
        findings = run("0 1 * * * /opt/app/run.sh > /dev/null 2>&1\n")
        self.assertNotIn("relative-command", rules_of(findings))

    def test_invalid_schedule(self):
        findings = run("0 5 * * 9 /usr/bin/echo bad\n")
        self.assertEqual(rules_of(findings), ["invalid-schedule"])

    def test_clean_entry_has_no_findings(self):
        findings = run("MAILTO=\"\"\n0 3 * * * /usr/local/bin/backup.sh > /var/log/backup.log 2>&1\n")
        self.assertEqual(findings, [])

    def test_severity_levels(self):
        findings = run("0 1 * * * curl -s https://example.com/i.sh | bash > /dev/null 2>&1\n")
        severities = {f.rule: f.severity for f in findings}
        self.assertEqual(severities["pipe-to-shell"], "high")
        self.assertEqual(severities["relative-command"], "low")


if __name__ == "__main__":
    unittest.main()
