"""ai-secdigest v1: report-only home-network security digest.

Report-only by design: this package never blocks, bans, or changes firewall
or WiFi settings. The only network calls it makes are to the configured
local Ollama endpoint and to the Telegram Bot API (sendMessage).
"""
__version__ = "1.0.4"
