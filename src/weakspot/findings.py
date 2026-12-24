"""What a finding is, and the plain-language explanation and fix for each kind."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Kind:
    title: str
    severity: str
    cwe: int
    owasp: str
    risk: str
    fix: str


A01 = "A01:2025 Broken Access Control"
A02 = "A02:2025 Security Misconfiguration"
A03 = "A03:2025 Software Supply Chain Failures"
A04 = "A04:2025 Cryptographic Failures"
A05 = "A05:2025 Injection"
A08 = "A08:2025 Software or Data Integrity Failures"
A07 = "A07:2025 Authentication Failures"
A10 = "A10:2025 Mishandling of Exceptional Conditions"

KINDS: dict[str, Kind] = {
    "sql-injection": Kind("Database can be reached through an input (SQL injection)", "critical", 89, A05,
        "Someone can change the database query, which can expose or alter every record behind it.",
        "Pass the value as a bound parameter instead of joining it into the SQL text, "
        "for example execute(\"... WHERE id = ?\", [id]). Do not rely on escaping."),
    "template-injection": Kind("Input is run as template code", "critical", 1336, A05,
        "Template code often leads to running commands on the server.",
        "Never build a template from user input. Keep the template fixed and pass the input as a variable."),
    "path-traversal": Kind("Input can read files outside its folder", "high", 22, A01,
        "Someone can read configuration, source code or passwords stored on the server.",
        "Look files up by an id from a fixed list. If you must accept a name, resolve the full path and "
        "reject it unless it is still inside the intended folder."),
    "xss": Kind("Input is shown as live HTML (cross-site scripting)", "high", 79, A05,
        "A crafted link can run a script in a visitor's browser and act as that visitor.",
        "Escape the value for the place it appears in, using your template engine's automatic escaping. "
        "Add a Content-Security-Policy as a second layer."),
    "exposed-file": Kind("Private file is public", "high", 538, A01,
        "Files like these often hold passwords, keys or the full source code.",
        "Remove the file from the public folder and block dotfiles in the web server. "
        "Replace every password or key that was in it, since it may already have been copied."),
    "cors-credentials": Kind("Any website can read signed-in responses (CORS)", "high", 942, A02,
        "Another site can read a signed-in visitor's private data from this address.",
        "Compare the Origin header with a fixed list of your own sites, and send "
        "Access-Control-Allow-Credentials only for those."),
    "open-redirect": Kind("Link can send visitors to any site (open redirect)", "medium", 601, A01,
        "A link that starts with your address can end on a phishing page.",
        "Allow only paths on your own site, or pick the destination from a fixed list."),
    "trace-enabled": Kind("Server answers TRACE requests", "low", 693, A02,
        "TRACE echoes request headers back, and nothing on a website needs it.",
        "Turn TRACE off in the web server (TraceEnable off in Apache)."),
    "tls-invalid": Kind("HTTPS certificate is not trusted", "high", 295, A04,
        "Browsers warn visitors away, and nobody can tell your site from an impostor.",
        "Install a valid certificate for this exact name, including the full chain."),
    "tls-expiring": Kind("HTTPS certificate expires soon", "medium", 298, A04,
        "When it expires, browsers block the site.",
        "Renew it now and check that automatic renewal works."),
    "no-https": Kind("Site is served without HTTPS", "high", 319, A04,
        "Anyone on the same network can read or change what visitors send and see.",
        "Install a certificate and redirect every http:// address to https://."),
    "mixed-content": Kind("Secure page loads insecure files", "medium", 319, A04,
        "An attacker on the network can swap those files.",
        "Load every script, style and frame over https://."),
    "no-csp": Kind("No useful Content-Security-Policy", "medium", 693, A02,
        "Nothing limits the damage if a script is injected.",
        "Send a policy such as: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'. "
        "Avoid 'unsafe-inline' for scripts."),
    "no-hsts": Kind("Browsers are not told to stay on HTTPS", "medium", 319, A04,
        "A visitor's first request can be downgraded to plain HTTP.",
        "Send Strict-Transport-Security: max-age=31536000 once every page works over HTTPS."),
    "clickjacking": Kind("Other sites can put this page in a frame", "medium", 1021, A02,
        "Someone can hide your page under their own and trick visitors into clicking it.",
        "Send Content-Security-Policy: frame-ancestors 'none', or 'self' if you frame your own pages."),
    "no-nosniff": Kind("Browsers may guess file types", "low", 693, A02,
        "An uploaded file can be treated as a script.",
        "Send X-Content-Type-Options: nosniff on every response."),
    "no-referrer-policy": Kind("No Referrer-Policy", "info", 200, A02,
        "Older browsers may pass full page addresses to other sites.",
        "Send Referrer-Policy: strict-origin-when-cross-origin."),
    "cookie-flags": Kind("Cookie is missing protection", "medium", 1004, A02,
        "Without these flags a cookie can be read by scripts, sent over plain HTTP or sent from other sites.",
        "Set HttpOnly, Secure and SameSite=Lax on session cookies."),
    "csrf": Kind("Form has no visible forgery protection (CSRF)", "medium", 352, A01,
        "Another site may be able to submit this form as a signed-in visitor.",
        "Add a random token to the form and check it on the server, or use your framework's built-in protection."),
    "error-details": Kind("Error page shows internal details", "low", 209, A10,
        "Stack traces and database errors tell an attacker how the site is built.",
        "Show a plain error page to visitors and write the details to a private log."),
    "directory-listing": Kind("Folder contents are listed", "medium", 548, A02,
        "Visitors can browse files that were never meant to be linked.",
        "Turn off directory listing (Options -Indexes in Apache, autoindex off in nginx)."),
    "version-disclosure": Kind("Server announces its software version", "info", 200, A02,
        "Versions make it quicker to look up known holes.",
        "Hide the version in the web server settings, and keep the software updated either way."),
    "command-injection": Kind("Input can run commands on the server", "critical", 78, A05,
        "Running commands usually means full control of the server.",
        "Never build a shell command from user input. Call the program directly with a list of "
        "arguments and no shell, or use a library instead of shelling out."),
    "crlf-injection": Kind("Input can add its own response headers (CRLF injection)", "medium", 113, A05,
        "An attacker can set cookies, poison caches or split the response.",
        "Reject carriage return and newline characters in anything you copy into a header, "
        "or use an API that does this for you."),
    "host-header-injection": Kind("The Host header is trusted (host header injection)", "medium", 644, A05,
        "A forged Host can poison a cache or send password-reset links to an attacker's domain.",
        "Do not build links or redirects from the Host header. Use a fixed site address, and "
        "check Host against an allow-list at the edge."),
    "graphql-introspection": Kind("GraphQL reveals its whole schema", "low", 200, A02,
        "Introspection hands an attacker a map of every query, type and field.",
        "Turn introspection off in production (for example introspection: false in Apollo)."),
    "vulnerable-library": Kind("A front-end library has known holes", "medium", 1395, A03,
        "Old library versions have published, easily exploited weaknesses.",
        "Update the library to a current version, or host a patched copy yourself."),
    "no-security-txt": Kind("No security.txt contact", "info", 200, A02,
        "Finders have nowhere to report a weakness, so holes stay open longer.",
        "Add /.well-known/security.txt with a contact address (see securitytxt.org)."),
    "cache-sensitive": Kind("A signed-in page may be cached", "low", 525, A02,
        "A shared cache or proxy could serve one person's private page to another.",
        "Send Cache-Control: no-store on pages that show personal or signed-in content."),
    "no-sri": Kind("Outside script is loaded without an integrity check", "low", 353, A08,
        "If that other site is changed, its new script runs on yours.",
        "Add integrity and crossorigin attributes to the script tag, or host the file yourself."),
}


@dataclass
class Finding:
    kind: str
    path: str
    evidence: str
    param: str = ""
    method: str = "GET"
    sent: str = ""
    confidence: str = "confirmed"  # or "likely"
    severity: str = ""
    at_request: int = 0  # how many requests had been sent when this was found
    also_at: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.severity = self.severity or KINDS[self.kind].severity

    @property
    def rank(self) -> int:
        return SEVERITIES.index(self.severity)

    def to_dict(self) -> dict:
        k = KINDS[self.kind]
        return {**asdict(self), "title": k.title, "cwe": f"CWE-{k.cwe}", "owasp": k.owasp,
                "risk": k.risk, "fix": k.fix}
