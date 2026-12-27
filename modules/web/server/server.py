import asyncio
import html
import os
import random
import re
import secrets
from email.utils import formatdate
from pathlib import Path

PORT = 8080
PAGE = Path(os.environ.get("SIGN_IN_PAGE", "/site/index.html"))
STYLE = random.Random(os.environ.get("SITE_SEED") or secrets.token_hex(16))
MAX_HEAD = 64 * 1024
HEAD_TIMEOUT = 15

REFUSAL = STYLE.choice((
    "Invalid username or password.", "The username or password is incorrect.",
    "Sign-in failed. Check your credentials and try again.", "Unknown user or wrong password.",
    "Authentication failed.", "Wrong credentials.", "We could not sign you in with these details.",
    "Login failed.", "Invalid credentials.", "Incorrect login or password.", "These credentials do not match our records.",
    "Access denied.", "Your username or password was not recognised.", "Sign-in failed, please try again.",
    "Please enter a correct username and password.",
))
COOKIE = STYLE.choice(("sid", "session", "sessionid", "connect.sid", "_session_id", "auth_session", "JSESSIONID", "SESSION",
                       "app_session", "_app_session", "portal_session", "usid"))
COOKIE_BYTES = STYLE.choice((12, 16, 18, 20, 24, 28, 32, 40))
COOKIE_FLAGS = STYLE.choice(("Path=/; HttpOnly; SameSite=Lax", "Path=/; HttpOnly", "Path=/; SameSite=Lax; HttpOnly",
                             "HttpOnly; Path=/; SameSite=Strict", "Path=/; Max-Age=7200; HttpOnly; SameSite=Lax"))
STATUS = STYLE.choice(("200 OK", "401 Unauthorized", "403 Forbidden", "422 Unprocessable Content"))
NO_CACHE = STYLE.choice(("no-store", "no-cache", "no-cache, private", "no-store, max-age=0", "private, no-store",
                         "no-cache, no-store, must-revalidate"))
COLOR = STYLE.choice(("#b3261e", "#c0392b", "#a61b1b", "#d64545", "#cc0000", "#dc2626", "#b71c1c", "crimson"))
NOTICE = STYLE.choice(('<p role="alert" style="color:{color}">{text}</p>', '<p class="error" style="color: {color}">{text}</p>',
                       '<div class="alert" style="color:{color}">{text}</div>', '<p style="color: {color}">{text}</p>',
                       '<div role="alert" style="color:{color};margin:12px 0">{text}</div>',
                       '<p style="color:{color}"><strong>{text}</strong></p>'))
# The time a password hash takes: the same for every account, known or not
CHECK_SECONDS = STYLE.uniform(0.07, 0.28)


def page(message=""):
    text = PAGE.read_text(encoding="utf-8")
    if message:
        notice = NOTICE.format(color=COLOR, text=html.escape(message)) + "\n"
        text = text.replace("<form", f"{notice}<form", 1)
    return text.encode()


async def answer(method, cookies):
    if method not in ("GET", "HEAD", "POST"):
        return "405 Method Not Allowed", b"", ["Allow: GET, HEAD, POST"]
    headers = [f"Cache-Control: {NO_CACHE}"]
    if not re.search(rf"(?:^|;\s*){re.escape(COOKIE)}=[0-9a-f]", cookies):
        headers.append(f"Set-Cookie: {COOKIE}={secrets.token_hex(COOKIE_BYTES)}; {COOKIE_FLAGS}")
    if method != "POST":
        return "200 OK", page(), headers
    await asyncio.sleep(max(0.03, random.gauss(CHECK_SECONDS, CHECK_SECONDS / 12)))
    return STATUS, page(REFUSAL), headers


async def handle(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
        lines = head.decode("latin-1").split("\r\n")
        method = lines[0].split(" ", 1)[0]
        cookies = "; ".join(line.split(":", 1)[1].strip() for line in lines if line.lower().startswith("cookie:"))
        status, body, headers = await answer(method, cookies)
        head = [f"HTTP/1.0 {status}", f"Date: {formatdate(usegmt=True)}", "Content-Type: text/html; charset=utf-8",
                f"Content-Length: {len(body)}", *headers, "Connection: close", "", ""]
        writer.write("\r\n".join(head).encode("latin-1") + (b"" if method == "HEAD" else body))
        await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
        pass
    finally:
        writer.close()


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", PORT, limit=MAX_HEAD, backlog=512)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
