# advisory-sweep

Find, in your own Drupal code, the bugs that Drupal security advisories have
already fixed in other modules.

Custom code, and contrib modules that have not opted into security advisory
coverage, get no review from the Drupal Security Team. Each published advisory
still shows a bug shape that happened once. This tool turns those shapes into
[Semgrep](https://semgrep.dev/docs/) rules and a routing checker, and runs them
over your code: variant analysis.

## Quick start

Requires [Docker](https://docs.docker.com/get-started/get-docker/) and
Python 3. Semgrep runs from its official image, offline and read-only, so
nothing else is installed.

```sh
cp targets.example.txt targets.txt   # list your custom modules and themes
./sweep.sh /tmp/sweep                # one JSON file per target
```

Or scan one directory:

```sh
./sg.sh path/to/my_module            # Semgrep rules
./routes.sh path/to/my_module        # *.routing.yml checker
```

Then triage every hit (below). A hit is a question, not a bug.

## What it checks

| File | What |
|---|---|
| `rules/drupal-taint.yml` | Data from a request, a form, a remote response or an LLM reaching a sink: XSS, SQL injection, open redirect, SSRF, code execution, file paths (taint mode, within one function) |
| `rules/drupal-patterns.yml` | Shapes to review even when the data's origin is not visible: `Markup::create($x)`, `#markup` with variables, `t($var)`, `accessCheck(FALSE)`, an entity loaded from the request without `access()`, `unserialize()` without `allowed_classes`, login without flood control, private-IP checks that miss IPv4-mapped IPv6 |
| `rules/drupal-twig.yml` | `\|raw` and `autoescape false` in Twig templates |
| `routes.py` | Routes with no access requirement, public routes, GET routes that change state without `_csrf_token`, and POST routes on cookie authentication without `_csrf_request_header_token` |

## Does it work?

`validate.py` downloads the last vulnerable release and the fixing release of
contrib projects that had an advisory, scans both, and counts a rule as
catching the bug when its finding disappears in the fix. Advisories come from
the [Drupal advisory database](https://github.com/DrupalSecurityTeam/drupal-advisory-database) (OSV).

```sh
python3 -I validate.py validation/2026-12-04-sample.json /tmp/validate
```

Result on 53 contrib advisories from 2024 to 2026: **16 caught**. CSRF (6 of 6)
and `unserialize()` (3 of 3) are solid; XSS (1 of 14) and SQL injection
(0 of 5) are weak. Most XSS fixes escape a value in a different method from the
one that prints it, and Semgrep CE follows data only within one function.
Details: [`validation/2026-12-04.md`](validation/2026-12-04.md).

## Triage

Read the code around each hit and give a verdict:

- **Bug:** fix it, with a test.
- **Hardening:** safe today, but one change away from a bug.
- **False positive:** say why, and fix the rule if it repeats.

Follow the Security Team's own policy for severity: something only a user with
a restricted permission (`administer site configuration`) can do is hardening,
not a vulnerability.

If a hit is in someone else's contrib module, do not post it publicly:
[report it privately to the Security Team](https://www.drupal.org/security-team/report-issue).

## Adding a rule after a new advisory

1. Diff the last vulnerable release against the fixed one on
   [git.drupalcode.org](https://git.drupalcode.org).
2. Write a rule only if the current rules miss that shape.
3. Add a bad and a good example to `tests/fixtures/` and run
   `./sg.sh tests/fixtures --json`: every bad line is flagged and the good file
   is not, except for INFO rules.
4. Prove it with `validate.py`: it flags the vulnerable release and not the
   fixed one.

## Limits

- Taint is tracked within one function. A value that crosses methods is caught
  only by the pattern rules.
- `SameSite=Lax`, the session cookie default in Drupal core, blocks most
  cross-site POSTs. The CSRF checks stay because sites can change it, and GET
  routes are not covered by it.
- The Semgrep image is `semgrep/semgrep:latest`, not pinned.

## AI disclosure

The rules, scripts and this README were written with Claude Code (Anthropic)
and reviewed by the maintainer. Every validation number comes from the
`validate.py` run committed in `validation/`.

## License

MIT. See [LICENSE](LICENSE).
