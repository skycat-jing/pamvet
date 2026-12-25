# pamvet

Static review of `/etc/pam.d` service stacks. It reads the PAM files and reports
the lines that quietly widen login access: `pam_permit` in an auth stack,
`auth optional pam_unix.so` (a failed password is ignored), `nullok`, weak
password hashes, `pam_exec`, `pam_rootok` in auth, `pam_wheel.so trust`, a
missing `pam_faillock` and a missing password-quality module.

Standard library only. Nothing is loaded and no PAM call is made.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `auth-pam-permit` | high | `pam_permit` in an `auth` line: authentication always succeeds. |
| `password-pam-permit` | high | `pam_permit` in a `password` line: anyone can set a password. |
| `auth-unix-optional` | high | `auth optional pam_unix.so`: a failed password check is ignored. |
| `unix-nullok` | high | `nullok` / `nullok_secure`: an empty password is accepted. |
| `pam-exec` | high | `pam_exec` runs an external command as root. |
| `rootok-in-auth` | medium | `pam_rootok` lets uid 0 skip the password check. |
| `unix-weak-hash` | medium | `pam_unix` with `md5`, `sha256` or `bigcrypt`. |
| `wheel-trust` | medium | `pam_wheel.so trust`: group members skip the password. |
| `password-no-quality` | medium | No `pam_pwquality` / `pam_cracklib` in the password stack. |
| `pwquality-weak-minlen` | medium | `minlen` below 8. |
| `account-pam-permit` | medium | `pam_permit` in an `account` line. |
| `no-faillock` | low | No `pam_faillock` (or `pam_tally2`) in the auth stack. |
| `pam-tally2-deprecated` | low | `pam_tally2` is replaced by `pam_faillock`. |
| `cracklib-deprecated` | low | `pam_cracklib` is superseded by `pam_pwquality`. |
| `session-pam-permit` | low | `pam_permit` in a `session` line. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m pamvet --help
```

## Usage

```console
$ pamvet /etc/pam.d
$ pamvet /etc/pam.d/sshd
$ pamvet /etc/pam.d --format json
$ pamvet /etc/pam.d --fail-on medium
```

A directory is read as a set of PAM services, named by file name, so
`@include common-auth` and `include common-auth` can be followed when checking
for `pam_faillock` and `pam_pwquality`.

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file or a line that could not be parsed.

## Example

`examples/pam.d/login`:

```pam
# PAM configuration for login with the usual problems
auth       required     pam_env.so
auth       optional     pam_unix.so nullok
auth       sufficient   pam_permit.so
account    required     pam_unix.so
account    sufficient   pam_permit.so
password   required     pam_unix.so md5
session    optional     pam_rootok.so
session    required     pam_exec.so /usr/local/bin/notify.sh
```

```console
$ PYTHONPATH=src python3 -m pamvet examples/pam.d --fail-on never
```

```
HIGH common-auth:3            auth-unix-optional
       auth optional pam_unix: a failed password check is ignored and login continues
       line: auth optional pam_unix
HIGH common-auth:3            unix-nullok
       nullok accepts an account with an empty password
       line: auth optional pam_unix
HIGH login:3                  auth-unix-optional
       auth optional pam_unix: a failed password check is ignored and login continues
       line: auth optional pam_unix
HIGH login:3                  unix-nullok
       nullok accepts an account with an empty password
       line: auth optional pam_unix
HIGH login:4                  auth-pam-permit
       pam_permit succeeds without checking anything; auth with it lets anyone in
       line: auth sufficient pam_permit
HIGH login:9                  pam-exec
       pam_exec runs an external command during authentication as root
       line: session required pam_exec
MED  common-account:3         account-pam-permit
       pam_permit in the account stack skips account expiry and lockout checks
       line: account sufficient pam_permit
MED  common-auth:2            rootok-in-auth
       pam_rootok lets uid 0 skip the password check in the auth stack
       line: auth sufficient pam_rootok
MED  common-pw:3              unix-weak-hash
       pam_unix hash argument sha256 is weaker than yescrypt or sha512
       line: password required pam_unix
MED  login:6                  account-pam-permit
       pam_permit in the account stack skips account expiry and lockout checks
       line: account sufficient pam_permit
MED  login:7                  password-no-quality
       the password stack has no pam_pwquality (or pam_cracklib), so weak passwords are accepted
       line: login
MED  login:7                  unix-weak-hash
       pam_unix hash argument md5 is weaker than yescrypt or sha512
       line: password required pam_unix
MED  sshd:2                   wheel-trust
       pam_wheel trust lets members of the group in without a password
       line: auth required pam_wheel
MED  su:5                     pwquality-weak-minlen
       minlen=6 allows passwords shorter than 8 characters
       line: password required pam_pwquality
LOW  common-auth:4            pam-tally2-deprecated
       pam_tally2 is replaced by pam_faillock on current distributions
       line: auth required pam_tally2
LOW  common-pw:2              cracklib-deprecated
       pam_cracklib is superseded by pam_pwquality
       line: password required pam_cracklib
LOW  login:2                  no-faillock
       the auth stack has no pam_faillock (or pam_tally2), so repeated failed passwords are not locked out
       line: login
LOW  su:2                     no-faillock
       the auth stack has no pam_faillock (or pam_tally2), so repeated failed passwords are not locked out
       line: su

summary: 6 high, 8 medium, 4 low in 7 file(s)
```

The clean example (`examples/clean-pam.d`) produces:

```console
$ PYTHONPATH=src python3 -m pamvet examples/clean-pam.d
pamvet: no findings in 4 file(s)
```

## Notes

- `@include` and `include` lines are followed within the directory you pass,
  up to 8 levels deep, when deciding whether `pam_faillock` or `pam_pwquality`
  is present. Included files are also scanned on their own.
- `no-faillock` is only reported for a service whose expanded stack has an
  `auth` line; `password-no-quality` only when the stack has a `password`
  line.
- Bracket controls such as `[success=1 default=ignore]` are kept as one
  control value and their `key=value` tokens can be read with
  `pamvet.parser.control_value`.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
