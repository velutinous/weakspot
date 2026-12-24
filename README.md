# WeakSpot

**Website:** https://velutinous.github.io/weakspot/ (enable GitHub Pages from the `docs/` folder to publish it)

WeakSpot looks for security weaknesses in a website you own or have written permission to test. It proves each one with harmless input, then says how to fix it. It needs Python 3.10 or newer and nothing else.

## Try the demo

```sh
pip install git+https://github.com/velutinous/weakspot
weakspot demo
```

This starts a made-up bakery site on your own computer that is full of holes, scans it, then scans a repaired copy. Open `weakspot-demo/report.html` to compare the two. To look around the vulnerable shop yourself, run `weakspot demo --serve`.

## Scan your own site

Reading only. This visits pages the way a browser would and checks headers, cookies, forms and certificates:

```sh
weakspot scan https://your-site.example
```

Active checks send test input, so you must first show that you control the site:

```sh
weakspot authorize https://your-site.example    # prints one line to put in a file on the site
weakspot scan https://your-site.example --active
```

The file is read again before every active scan. Take it down to switch active scanning off. Sites running on your own computer don't need it.

Useful options:

| Option | What it does |
|---|---|
| `--include-post-forms` | Also submits forms. This can store test entries, so use a test copy of the site. |
| `--header 'Cookie: ...'` | Scans as a signed-in test account. The value is not written to the report. |
| `--rate 2` | Slows down. The default is 5 requests a second and the most is 20. |
| `--login-url` / `--login-data` | With `--active`, signs in first (`--login-data 'user=me&pass=secret'`) so it can scan pages behind a login. |
| `--fail-on high` | Exits with 1 if anything that serious is found, for use in CI. |

Exit codes: 0 finished, 1 `--fail-on` reached, 2 refused or could not start, 3 stopped early.

## What it checks

- **Active:** SQL injection, command injection, cross-site scripting, template injection, file access outside a folder, header/CRLF injection, host-header injection, open redirects, exposed private files, cross-site reading (CORS), GraphQL introspection, TRACE.
- **Reading only:** HTTPS and certificate, Content-Security-Policy, HSTS, framing, cookie flags, cacheable signed-in pages, forgery protection on forms, mixed content, known-vulnerable JavaScript libraries, outside scripts without integrity checks, folder listings, missing security.txt, error details, version numbers.

Each finding carries its CWE number and OWASP Top 10:2025 category.

Every scan ends with a **grade from A to F** and a one-line summary, plus three files in the output folder: `report.html` (what to read), `report.json` and `report.sarif` (for tools and CI; GitHub code scanning reads SARIF).

## Limits it keeps to

- It stays on the one address you give it and never follows a link or redirect elsewhere.
- It skips links and forms that look like sign out, delete, pay, order or password change.
- SQL tests only narrow a query. They never widen it, chain statements or slow the database down.
- It does not store the contents of private files it finds.
- It names itself in the User-Agent, and stops if the site answers 429 or 503 or stops responding.

## What it cannot tell you

A clean report means these checks found nothing, not that the site is safe. It does not run page scripts, so it misses pages and holes that only exist in the browser. It does not test who may see which records, business rules, file uploads, stored scripting or known holes in the software you run. For anything that handles money or personal data, have a person test it too.

## Tests

From a copy of this repository:

```sh
pip install pytest
pytest
```

The tests require every planted hole in the bakery to be found, with no extra findings, and the repaired copy to come back clean.

## Licence

MIT
