from __future__ import annotations

import html
import re
import secrets
import textwrap
from datetime import datetime, timezone
from typing import Dict, List, NamedTuple, Optional

WEB_SITES = ("nginx-welcome", "maintenance", "coming-soon", "portal", "company", "status", "webmail", "client-area")
SIGN_IN_SITES = ("portal", "webmail", "client-area")
# The daemon reads the attempts made on these forms (log_parser.py)
FORM_PATHS = ("/login", "/signin", "/sign-in", "/auth", "/auth/login", "/account/login", "/session", "/user/login")
USER_FIELDS = ("username", "user", "login", "email", "userid", "account")
PASSWORD_FIELDS = ("password", "passwd", "pass", "pwd")

_NGINX_WELCOME = """<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
"""

# Background, text, secondary text, accent
_THEMES = (
    ("#f7f7f5", "#222", "#666", "#2f5d8a"), ("#ffffff", "#1d2733", "#5b6776", "#0b6e4f"),
    ("#10151c", "#e6e9ee", "#9aa4b2", "#4f8cc9"), ("#fbfaf7", "#2b2b2b", "#707070", "#8a4b2f"),
    ("#f4f6f9", "#1f2937", "#6b7280", "#1d4ed8"), ("#f5f5f5", "#333", "#777", "#00796b"),
    ("#1b1f24", "#dddddd", "#8f98a3", "#d08c3f"), ("#eef2f3", "#263238", "#607d8b", "#37474f"),
    ("#fffdf8", "#3a3226", "#7d7466", "#a0522d"), ("#fafbfc", "#24292e", "#586069", "#6f42c1"),
)
_FONTS = ("-apple-system, 'Segoe UI', Roboto, sans-serif", "Helvetica, Arial, sans-serif", "system-ui, sans-serif",
          "Georgia, 'Times New Roman', serif", "Verdana, Geneva, sans-serif", "'Open Sans', Arial, sans-serif",
          "Tahoma, sans-serif", "'Trebuchet MS', Helvetica, sans-serif", "Arial, sans-serif", "Cambria, Georgia, serif")
_BOXES = ("wrap", "container", "box", "page", "content", "inner", "card", "panel", "main", "center", "layout", "site")
_FOOTERS = ("&copy; {year} {brand}", "&copy; {year} {brand}. All rights reserved.", "{brand} &copy; {year}",
            "Copyright &copy; {year} {brand}", "&copy; {brand}, {year}", "{brand} - {year}", "(c) {year} {brand}",
            "&copy; {since}-{year} {brand}")


class Page(NamedTuple):
    title: str
    body: List[str]
    styles: Dict[str, str]


def _maintenance(rng, name: str) -> Page:
    heading = rng.choice(("We'll be back shortly", "Scheduled maintenance", "Site under maintenance", "Back soon",
                          "Down for maintenance", "Temporarily unavailable", "We are upgrading our systems",
                          "Maintenance in progress"))
    text = rng.choice((
        f"The {name} website is undergoing scheduled maintenance. Thank you for your patience.",
        f"{name} is currently offline while we carry out planned work.",
        "We are performing some maintenance at the moment. Please check back later.",
        "Our site is being updated. Service will resume as soon as possible.",
        f"Planned work is in progress on {name} services. We apologise for the inconvenience.",
        "This service is unavailable while we install an update.",
        "We are moving to a new server. Normal service will be back soon.",
        f"The team at {name} is working on it. Please try again in a while."))
    more = rng.choice(("", "", "Existing orders are not affected.", "Email and phone support remain available.",
                       "No action is needed on your side.", "Please refresh this page from time to time."))
    title = rng.choice((f"{name} - Scheduled maintenance", f"Maintenance | {name}", f"{name}: back soon", "Maintenance",
                        f"{heading} - {name}", name))
    return Page(title, [f"<h1>{heading}</h1>", f"<p>{text}</p>"] + ([f"<p>{more}</p>"] if more else []), {})


def _coming_soon(rng, name: str) -> Page:
    text = rng.choice(("Our new website is coming soon.", "A new site is on its way.", "Website under construction.",
                       "We are working on something new.", "This site will open shortly.", "Launching soon.",
                       "Our website is being rebuilt. Come back soon.", "New website, same team. Stay tuned."))
    heading = rng.choice((name, name, "Coming soon", "Under construction", f"Welcome to {name}"))
    more = rng.choice(("", "", "For any question, please contact your usual representative.",
                       "In the meantime, our offices remain open.", "Thank you for your interest."))
    title = rng.choice((name, f"{name} - Coming soon", f"{name} | Under construction", "Coming soon"))
    return Page(title, [f"<h1>{heading}</h1>", f"<p>{text}</p>"] + ([f"<p>{more}</p>"] if more else []), {})


def _company(rng, name: str) -> Page:
    line = rng.choice(("Reliable service for businesses since {since}.", "We help companies run better every day.",
                       "Independent, local and close to our customers.", "Practical solutions for demanding projects.",
                       "Your partner for the long run.", "Built on experience, driven by results.",
                       "Quality work, on time.", "Simple answers to complex needs."))
    blocks = rng.sample((
        ("About us", "{name} works with small and medium-sized companies across the region."),
        ("Services", "Planning, installation, support and training, delivered by one team."),
        ("Our approach", "We listen first, then propose a plan that fits your budget."),
        ("Careers", "We are always happy to hear from motivated people."),
        ("Contact", "Our office is open Monday to Friday, 9 am to 5.30 pm."),
        ("Customers", "More than {many} organisations trust us with their daily operations."),
        ("Quality", "Every project is followed by a dedicated manager from start to finish."),
        ("News", "Our team is growing: three new colleagues joined us this quarter."),
        ("Support", "Existing customers can reach our help desk by phone or email."),
        ("Partners", "We select our suppliers with care and work with them over time.")), rng.randint(2, 5))
    known = {"name": name, "since": rng.randint(1986, 2014), "many": rng.choice((40, 60, 80, 120, 150, 200, 300))}
    level = rng.choice(("h2", "h3"))
    body = [f"<h1>{name}</h1>", f"<p>{line.format(**known)}</p>"]
    if rng.random() < 0.5:
        body.append("<nav>" + " ".join(f'<a href="#{title.split()[0].lower()}">{title}</a>' for title, _ in blocks) + "</nav>")
    for title, text in blocks:
        body.append(f'<section id="{title.split()[0].lower()}">\n<{level}>{title}</{level}>\n<p>{text.format(**known)}</p>\n</section>')
    title = rng.choice((name, f"{name} - Home", f"Home | {name}", f"{name} - Official website", f"Welcome - {name}"))
    return Page(title, body, {"section": f"margin-top: {rng.choice(('1.5rem', '2rem', '28px', '36px'))}",
                              "nav a": f"margin-right: {rng.choice(('1rem', '14px', '18px'))}"})


def _status(rng, name: str) -> Page:
    services = rng.sample(("API", "Customer portal", "Email", "File transfer", "Website", "Billing", "VPN", "Database",
                           "Backups", "Authentication", "Reporting", "Search", "Phone support", "Webhooks"), rng.randint(3, 7))
    good = rng.choice(("Operational", "Online", "OK", "Up", "Available", "Running normally"))
    bad = rng.choice(("Degraded", "Maintenance", "Slow", "Partial outage", "Under observation"))
    states = [good] * len(services)
    if rng.random() < 0.4:
        states[rng.randrange(len(states))] = bad
    summary = "Some services are affected." if bad in states else rng.choice((
        "All systems operational.", "All services are running normally.", "No incident reported.",
        "Everything is up and running."))
    heading = rng.choice((f"{name} status", "Service status", "System status", f"{name} - current status"))
    if rng.random() < 0.5:
        rows = "\n".join(f"<tr><td>{service}</td><td>{state}</td></tr>" for service, state in zip(services, states))
        shown = f"<table>\n{rows}\n</table>"
    else:
        shown = "<ul>\n" + "\n".join(f"<li>{service}: <strong>{state}</strong></li>"
                                     for service, state in zip(services, states)) + "\n</ul>"
    history = rng.choice(("", "<p>No incidents in the last 30 days.</p>", "<p>Past incidents are listed on request.</p>",
                          "<p>This page is updated by hand by the operations team.</p>"))
    return Page(rng.choice((heading, f"Status | {name}", f"{name} status page")),
                [f"<h1>{heading}</h1>", f"<p>{summary}</p>", shown] + ([history] if history else []),
                {"td": f"padding: {rng.choice(('.4rem .8rem .4rem 0', '6px 14px 6px 0', '8px 12px'))}",
                 "li": f"margin: {rng.choice(('.4rem 0', '6px 0', '8px 0'))}"})


_SIGN_IN = {
    "portal": (("{name} intranet", "{name} portal", "Employee portal", "{name} staff access", "Internal access",
                "{name} extranet", "Corporate sign-in", "{name} workspace"),
               ("Authorized personnel only. Sign in with your corporate account.",
                "Please sign in to continue.", "Restricted access. All connections are logged.",
                "Use your company credentials.", "For {name} employees only.",
                "Enter your username and password to access internal resources.",
                "This system is reserved for authorized users.", "Sign in to reach your applications.")),
    "webmail": (("{name} webmail", "Webmail", "{name} Mail", "Mail access", "Sign in to your mailbox", "{name} email",
                 "Webmail login", "Your {name} mailbox"),
                ("Enter your address and password to read your messages.", "Please log in to your mailbox.",
                 "Access your email from anywhere.", "Use the same password as on your computer.",
                 "Mailbox access for {name} users.", "Close your browser after use on a shared computer.",
                 "Your session ends after 30 minutes without activity.", "Need help? Contact the help desk.")),
    "client-area": (("{name} client area", "Customer login", "{name} customer portal", "My account", "Client access",
                     "Your {name} account", "Customer space", "{name} - My space"),
                    ("Follow your orders and download your invoices.", "Sign in to manage your account.",
                     "Access your documents and support requests.", "Log in with the details you received by email.",
                     "This area is reserved for our customers.", "Your contracts and invoices in one place.",
                     "Welcome back. Please sign in.", "Not registered yet? Ask your account manager.")),
}
_USER_LABELS = {"email": ("Email", "Email address", "E-mail"), "userid": ("User ID", "Employee number", "Identifier"),
                "account": ("Account", "Account name", "Customer number")}


def _sign_in(rng, name: str, site: str) -> Page:
    headings, texts = _SIGN_IN[site]
    button = rng.choice(("Sign in", "Log in", "Login", "Continue", "Connect", "Submit", "Enter", "Access"))
    field = rng.choice(USER_FIELDS if site != "webmail" else ("email", "email", "username", "login", "user"))
    secret = rng.choice(PASSWORD_FIELDS)
    labels = _USER_LABELS.get(field, ("Username", "User name", "User", "Login"))
    shown = (rng.choice(labels), rng.choice(("Password", "Password", "Your password")))
    names = ((field, "text" if field != "email" or rng.random() < 0.5 else "email", "username"),
             (secret, "password", "current-password"))
    style = rng.choice(("placeholder", "label", "both"))
    lines = [f'<form method="post" action="{rng.choice(FORM_PATHS)}">']
    for (key, kind, hint), label in zip(names, shown):
        given = f' type="{kind}"' if kind != "text" or rng.random() < 0.5 else ""
        extra = f' placeholder="{label}"' if style != "label" else ""
        extra += f' autocomplete="{hint}"' if rng.random() < 0.6 else ""
        extra += " required" if rng.random() < 0.4 else ""
        if style != "placeholder":
            lines.append(f'<label for="{key}">{label}</label>')
            given += f' id="{key}"'
        lines.append(f'<input name="{key}"{given}{extra}>')
    lines += [f'<button type="submit">{button}</button>', "</form>"]
    gap, radius = rng.choice((".75rem", "12px", "10px", "1rem", ".6rem")), rng.choice(("0", "2px", "3px", "4px", "6px", "8px"))
    padding = rng.choice((".6rem .7rem", "10px", "8px 10px", ".7rem", "12px 14px"))
    heading = rng.choice(headings).format(name=name)
    title = rng.choice((f"{name} - {button}", heading, f"{heading} | {name}", button, f"{button} - {name}"))
    return Page(title, [f"<h1>{heading}</h1>", f"<p>{rng.choice(texts).format(name=name)}</p>", "\n".join(lines)], {
        "form": f"margin-top: {rng.choice(('1.5rem', '20px', '1.25rem', '24px'))}; display: grid; gap: {gap}",
        "input": f"padding: {padding}; border: 1px solid {rng.choice(('#bbb', '#ccc', '#cbd2d9', '#999', '#d0d7de'))}; "
                 f"border-radius: {radius}; font: inherit",
        "button": f"padding: {padding.split(' ')[0]}; border: 0; border-radius: {radius}; background: {{accent}}; "
                  "color: #fff; font: inherit"})


def _document(rng, page: Page, brand: str, year: int) -> str:
    background, text, muted, accent = rng.choice(_THEMES)
    box, tag = rng.choice(_BOXES), rng.choice(("main", "div", "div", "article"))
    selector, opening = (tag, f"<{tag}>") if tag == "main" and rng.random() < 0.6 else (f".{box}", f'<{tag} class="{box}">')
    size, line = rng.choice(("1.6rem", "1.8rem", "26px", "2rem", "28px", "1.5rem")), rng.choice(("1.5", "1.6", "1.7", "1.55"))
    width = rng.choice(("36rem", "32rem", "560px", "640px", "40rem", "480px", "720px", "30rem"))
    if page.styles.get("section"):
        width = rng.choice(("52rem", "760px", "860px", "60rem"))
    body_rule = f"margin: 0; font-family: {rng.choice(_FONTS)}; background: {background}; color: {text}"
    box_rule = f"max-width: {width}; margin: {rng.choice(('12vh', '10vh', '80px', '15vh', '6rem', '4rem'))} auto; " \
               f"padding: {rng.choice(('0 1.5rem', '0 20px', '1rem', '24px', '2rem'))}"
    layout = rng.randrange(4)
    if layout == 1:
        body_rule += "; min-height: 100vh; display: flex; align-items: center; justify-content: center"
        box_rule = f"width: {width}; max-width: 90%; padding: {rng.choice(('1.5rem', '20px', '2rem'))}"
    elif layout == 2:
        box_rule += f"; border-top: {rng.choice(('3px', '4px', '6px'))} solid {accent}"
    elif layout == 3:
        body_rule += "; text-align: center"
    rules = {"body": body_rule, selector: box_rule,
             "h1": f"font-size: {size}; font-weight: {rng.choice(('400', '500', '600', '700'))}; "
                   f"margin: 0 0 {rng.choice(('.75rem', '1rem', '12px', '16px'))}",
             "p": f"line-height: {line}; color: {muted}", "a": f"color: {accent}",
             **{name: rule.replace("{accent}", accent) for name, rule in page.styles.items()}}
    footer_tag = rng.choice(("footer", "footer", "small", 'p class="legal"'))
    rules[".legal" if " " in footer_tag else footer_tag] = \
        f"display: block; margin-top: {rng.choice(('3rem', '40px', '2rem', '50px'))}; font-size: " \
        f"{rng.choice(('.8rem', '12px', '13px', '.85rem'))}; color: {muted}"
    if rng.random() < 0.5:
        rules = dict([next(iter(rules.items()))] + rng.sample(list(rules.items())[1:], len(rules) - 1))
    if rng.random() < 0.5:
        css = "\n".join(f"{name} {{ {rule}; }}" for name, rule in rules.items())
    else:
        css = "\n".join(f"{name} {{\n  " + ";\n  ".join(rule.split("; ")) + ";\n}" for name, rule in rules.items())
    footer = rng.choice(_FOOTERS).format(year=year, brand=brand, since=year - rng.randint(3, 25))
    metas = ['<meta charset="utf-8">', '<meta name="viewport" content="width=device-width, initial-scale=1">']
    metas += rng.sample((f'<meta name="description" content="{brand}">', '<meta name="robots" content="noindex">',
                         f'<meta name="author" content="{brand}">', f'<meta name="theme-color" content="{accent}">',
                         '<link rel="icon" href="data:,">'), rng.choice((0, 0, 1, 2)))
    head = [*metas, f"<title>{page.title}</title>"] if rng.random() < 0.6 else [metas[0], f"<title>{page.title}</title>", *metas[1:]]
    lines = [rng.choice(("<!DOCTYPE html>", "<!doctype html>")), rng.choice(('<html lang="en">', '<html lang="en">', "<html>")),
             "<head>", *head, "<style>", css, "</style>", "</head>", "<body>", opening, *page.body]
    closing = [f"<{footer_tag}>{footer}</{footer_tag.split(' ')[0]}>", f"</{tag}>"]
    lines += closing if rng.random() < 0.7 else closing[::-1]
    text = "\n".join([*lines, "</body>", "</html>"]) + "\n"
    return _indented(text, rng.choice((2, 4))) if rng.random() < 0.6 else text


# As an editor does it: one level for each open element
def _indented(text: str, step: int) -> str:
    depth, out = 0, []
    for line in text.splitlines():
        opened = len(re.findall(r"<(?!meta|link|input|br|!)[a-z][^>]*>", line))
        closed = line.count("</")
        if line.startswith("</"):
            depth -= 1
            closed -= 1
        out.append(textwrap.indent(line, " " * step * max(0, depth - 1)))
        depth += opened - closed
    return "\n".join(out) + "\n"


def render_site(site: str, brand: str, year: Optional[int] = None, rng=None) -> str:
    if site == "nginx-welcome":
        return _NGINX_WELCOME
    rng, name = rng or secrets.SystemRandom(), html.escape(brand)
    if site in SIGN_IN_SITES:
        page = _sign_in(rng, name, site)
    else:
        page = {"maintenance": _maintenance, "coming-soon": _coming_soon, "company": _company, "status": _status}[site](rng, name)
    return _document(rng, page, name, year or datetime.now(timezone.utc).year)


class Form(NamedTuple):
    path: str
    user_field: str


# The form of the page as it is: a page made by a previous version, or by hand, has its own
def read_form(text: str) -> Form:
    action = re.search(r'<form[^>]*\saction="(/[\w/.-]*)"', text)
    fields = re.findall(r'<input[^>]*\sname="([\w-]+)"', text)
    known = [name for name in fields if name in USER_FIELDS]
    return Form(action[1] if action else FORM_PATHS[0], known[0] if known else USER_FIELDS[0])
