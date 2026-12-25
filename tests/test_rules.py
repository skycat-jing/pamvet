import unittest

from pamvet.parser import PamError, control_value, parse_service
from pamvet.rules import analyse_text


class ParserTests(unittest.TestCase):
    def test_simple_line(self):
        service = parse_service("auth required pam_unix.so nullok\n")
        line = service.lines[0]
        self.assertEqual(line.type, "auth")
        self.assertEqual(line.control, "required")
        self.assertEqual(line.module_name, "pam_unix")
        self.assertEqual(line.args, ["nullok"])

    def test_comments_and_blank_lines(self):
        service = parse_service("# c\n\nauth required pam_unix.so\n")
        self.assertEqual(len(service.lines), 1)
        self.assertEqual(service.lines[0].line, 3)

    def test_bracket_control(self):
        text = "auth [success=1 default=ignore] pam_succeed_if.so user = alice\n"
        service = parse_service(text)
        self.assertTrue(service.lines[0].has_bracket_control)
        self.assertEqual(control_value(service.lines[0].control, "success"), "1")

    def test_unterminated_bracket(self):
        with self.assertRaises(PamError):
            parse_service("auth [success=1 pam_succeed_if.so\n")

    def test_include(self):
        service = parse_service("@include common-auth\ninclude common-account\n")
        self.assertEqual(service.includes, ["common-auth", "common-account"])
        self.assertEqual(service.lines, [])

    def test_unknown_type(self):
        with self.assertRaises(PamError):
            parse_service("bogus required pam_unix.so\n")

    def test_missing_module(self):
        with self.assertRaises(PamError):
            parse_service("auth required\n")

    def test_quoted_arg(self):
        service = parse_service('auth required pam_exec.so /usr/bin/env "A B"\n')
        self.assertEqual(service.lines[0].args, ["/usr/bin/env", "A B"])


class RuleTests(unittest.TestCase):
    def rules(self, text, **kw):
        return [f.rule for f in analyse_text(text, **kw)]

    def test_auth_pam_permit(self):
        self.assertIn("auth-pam-permit", self.rules("auth sufficient pam_permit.so\n"))

    def test_password_pam_permit(self):
        self.assertIn("password-pam-permit", self.rules("password required pam_permit.so\n"))

    def test_account_pam_permit(self):
        self.assertIn("account-pam-permit", self.rules("account sufficient pam_permit.so\n"))

    def test_session_pam_permit(self):
        self.assertIn("session-pam-permit", self.rules("session optional pam_permit.so\n"))

    def test_pam_exec(self):
        self.assertIn("pam-exec", self.rules("session required pam_exec.so /bin/true\n"))

    def test_auth_unix_optional(self):
        self.assertIn("auth-unix-optional", self.rules("auth optional pam_unix.so\n"))

    def test_nullok(self):
        self.assertIn("unix-nullok", self.rules("auth required pam_unix.so nullok\n"))

    def test_weak_hash(self):
        self.assertIn("unix-weak-hash", self.rules("password required pam_unix.so md5\n"))
        self.assertIn("unix-weak-hash", self.rules("password required pam_unix.so sha256\n"))
        self.assertNotIn("unix-weak-hash", self.rules("password required pam_unix.so yescrypt\n"))

    def test_rootok(self):
        self.assertIn("rootok-in-auth", self.rules("auth sufficient pam_rootok.so\n"))

    def test_wheel_trust(self):
        self.assertIn("wheel-trust", self.rules("auth required pam_wheel.so trust\n"))
        self.assertNotIn("wheel-trust", self.rules("auth required pam_wheel.so use_uid\n"))

    def test_pwquality_minlen(self):
        self.assertIn("pwquality-weak-minlen", self.rules("password requisite pam_pwquality.so minlen=6\n"))
        self.assertNotIn("pwquality-weak-minlen", self.rules("password requisite pam_pwquality.so minlen=12\n"))

    def test_tally2_deprecated(self):
        self.assertIn("pam-tally2-deprecated", self.rules("auth required pam_tally2.so deny=3\n"))

    def test_cracklib_deprecated(self):
        self.assertIn("cracklib-deprecated", self.rules("password required pam_cracklib.so minlen=8\n"))

    def test_no_faillock(self):
        rules = self.rules("auth required pam_unix.so\naccount required pam_unix.so\n")
        self.assertIn("no-faillock", rules)

    def test_faillock_present(self):
        text = "auth required pam_faillock.so preauth\nauth required pam_unix.so\nauth required pam_faillock.so authfail\n"
        self.assertNotIn("no-faillock", self.rules(text))

    def test_no_password_quality(self):
        rules = self.rules("auth required pam_unix.so\npassword required pam_unix.so yescrypt\n")
        self.assertIn("password-no-quality", rules)

    def test_password_quality_present(self):
        text = "password requisite pam_pwquality.so minlen=12\npassword required pam_unix.so yescrypt\n"
        self.assertNotIn("password-no-quality", self.rules(text))

    def test_include_expansion(self):
        services = {
            "common-auth": "auth required pam_faillock.so preauth\nauth required pam_unix.so\n",
            "common-pw": "password requisite pam_pwquality.so minlen=12\npassword required pam_unix.so yescrypt\n",
        }
        text = "@include common-auth\n@include common-pw\n"
        rules = self.rules(text, service="sshd", services=services)
        self.assertNotIn("no-faillock", rules)
        self.assertNotIn("password-no-quality", rules)

    def test_clean_service_has_no_findings(self):
        text = (
            "auth required pam_faillock.so preauth\n"
            "auth sufficient pam_unix.so\n"
            "auth required pam_faillock.so authfail\n"
            "account required pam_unix.so\n"
            "password requisite pam_pwquality.so minlen=12\n"
            "password required pam_unix.so yescrypt\n"
        )
        self.assertEqual(analyse_text(text, "sshd"), [])


if __name__ == "__main__":
    unittest.main()
