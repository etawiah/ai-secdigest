"""Telegram sendMessage via the existing alert bot. Secrets are never printed or logged."""
from __future__ import annotations

import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_MSG = 4000
MAX_PARTS = 4


class TelegramError(Exception):
    pass


def read_env_file(path: str) -> dict:
    """Parse KEY=VALUE lines (optional 'export ', quotes). Never executed by a shell."""
    out = {}
    if not path:
        return out
    try:
        st = os.stat(path)
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            print(f"warning: {path} is group/world accessible; chmod 600 recommended", file=sys.stderr)
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.removeprefix("export ").split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        raise TelegramError("telegram env file not readable") from None
    return out


def credentials(tcfg: dict, environ=None) -> tuple[str, str]:
    environ = os.environ if environ is None else environ
    token, chat = environ.get(tcfg["token_var"]), environ.get(tcfg["chat_id_var"])
    if not (token and chat) and tcfg.get("env_file"):
        f = read_env_file(tcfg["env_file"])
        token = token or f.get(tcfg["token_var"])
        chat = chat or f.get(tcfg["chat_id_var"])
    if not token or not chat:
        raise TelegramError("telegram credentials not configured")
    return token, chat


def split_message(text: str) -> list[str]:
    parts, cur = [], ""
    for line in text.split("\n"):
        line = line[:MAX_MSG]
        if len(cur) + len(line) + 1 > MAX_MSG:
            parts.append(cur)
            cur = ""
        cur = f"{cur}\n{line}" if cur else line
    if cur:
        parts.append(cur)
    if len(parts) > MAX_PARTS:
        parts = parts[:MAX_PARTS]
        parts[-1] = parts[-1][: MAX_MSG - 40] + "\n[truncated]"
    return parts


def send(text: str, tcfg: dict, environ=None, opener=None) -> int:
    """Send as plain text (no parse_mode). Returns number of messages sent."""
    token, chat = credentials(tcfg, environ)
    opener = opener or urllib.request.urlopen
    url = f"{tcfg['api_base'].rstrip('/')}/bot{token}/sendMessage"
    sent = 0
    for part in split_message(text):
        body = urllib.parse.urlencode({"chat_id": chat, "text": part,
                                       "disable_web_page_preview": "true"}).encode()
        req = urllib.request.Request(url, data=body, method="POST")
        try:
            with opener(req, timeout=float(tcfg["timeout_seconds"])) as resp:
                obj = json.loads(resp.read(100_000) or b"{}")
        except urllib.error.HTTPError as e:
            raise TelegramError(f"telegram HTTP {e.code}") from None  # no URL (contains token)
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise TelegramError(f"telegram send failed: {type(e).__name__}") from None
        if not obj.get("ok"):
            raise TelegramError("telegram API returned ok=false")
        mid = None
        result = obj.get("result")
        if isinstance(result, dict):
            mid = result.get("message_id")
        # Journal only ok + message_id; never token, chat id, or URL.
        print(f"telegram ok=true message_id={mid}", file=sys.stderr, flush=True)
        sent += 1
    return sent
