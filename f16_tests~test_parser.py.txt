import unittest

from cronvet.parser import parse_crontab, validate_field


class ValidateFieldTest(unittest.TestCase):
    def test_wildcard_and_step(self):
        self.assertIsNone(validate_field("*", 0))
        self.assertIsNone(validate_field("*/5", 0))

    def test_ranges_and_lists(self):
        self.assertIsNone(validate_field("1-5", 1))
        self.assertIsNone(validate_field("1,15,30", 0))
        self.assertIsNone(validate_field("0-30/10", 0))

    def test_names(self):
        self.assertIsNone(validate_field("mon-fri", 4))
        self.assertIsNone(validate_field("jan,dec", 3))
        self.assertIsNone(validate_field("7", 4))

    def test_out_of_bounds(self):
        self.assertIsNotNone(validate_field("60", 0))
        self.assertIsNotNone(validate_field("24", 1))
        self.assertIsNotNone(validate_field("0", 2))
        self.assertIsNotNone(validate_field("13", 3))
        self.assertIsNotNone(validate_field("8", 4))

    def test_malformed(self):
        self.assertIsNotNone(validate_field("*/0", 0))
        self.assertIsNotNone(validate_field("5-2", 0))
        self.assertIsNotNone(validate_field("abc", 0))
        self.assertIsNotNone(validate_field("1,,2", 0))
        self.assertIsNotNone(validate_field("", 0))


class ParseCrontabTest(unittest.TestCase):
    def test_user_entry(self):
        entries, envs, issues = parse_crontab("0 3 * * * /usr/bin/backup.sh --full\n")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].line, 1)
        self.assertEqual(entries[0].fields, ["0", "3", "*", "*", "*"])
        self.assertEqual(entries[0].command, "/usr/bin/backup.sh --full")
        self.assertIsNone(entries[0].user)
        self.assertEqual(issues, [])

    def test_system_entry_has_user(self):
        entries, envs, issues = parse_crontab("0 2 * * * root /usr/bin/job.sh\n", system=True)
        self.assertEqual(entries[0].user, "root")
        self.assertEqual(entries[0].command, "/usr/bin/job.sh")

    def test_env_and_comments(self):
        text = "# comment\nMAILTO=\"ops@example.com\"\nPATH=/usr/bin:/bin\n\n0 1 * * * /bin/true\n"
        entries, envs, issues = parse_crontab(text)
        self.assertEqual([e.name for e in envs], ["MAILTO", "PATH"])
        self.assertEqual(envs[0].value, "ops@example.com")
        self.assertEqual(envs[0].line, 2)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].line, 5)

    def test_macro(self):
        entries, _, issues = parse_crontab("@daily /usr/bin/job.sh\n")
        self.assertEqual(entries[0].schedule, "@daily")
        self.assertEqual(entries[0].command, "/usr/bin/job.sh")
        self.assertEqual(issues, [])

    def test_macro_system(self):
        entries, _, _ = parse_crontab("@reboot root /usr/local/bin/start.sh\n", system=True)
        self.assertEqual(entries[0].user, "root")
        self.assertEqual(entries[0].command, "/usr/local/bin/start.sh")

    def test_unknown_macro(self):
        _, _, issues = parse_crontab("@sometimes /bin/true\n")
        self.assertEqual(len(issues), 1)
        self.assertIn("@sometimes", issues[0].message)

    def test_short_line(self):
        entries, _, issues = parse_crontab("0 1 * *\n")
        self.assertEqual(entries, [])
        self.assertEqual(len(issues), 1)

    def test_bad_schedule_skips_entry(self):
        entries, _, issues = parse_crontab("0 5 * * 9 /usr/bin/echo bad\n")
        self.assertEqual(entries, [])
        self.assertEqual(len(issues), 1)
        self.assertIn("day-of-week", issues[0].message)

    def test_system_missing_user(self):
        entries, _, issues = parse_crontab("0 2 * * * /usr/bin/job.sh\n", system=True)
        self.assertEqual(entries, [])
        self.assertEqual(len(issues), 1)

    def test_command_with_equals_is_not_env(self):
        entries, envs, _ = parse_crontab("0 1 * * * /usr/bin/run FOO=bar\n")
        self.assertEqual(envs, [])
        self.assertEqual(entries[0].command, "/usr/bin/run FOO=bar")


if __name__ == "__main__":
    unittest.main()
