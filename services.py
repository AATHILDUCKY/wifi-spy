"""Domain -> service/category classification for the WiFi monitor.

Used to turn raw domains (DNS queries, HTTP hosts, TLS SNI) into understandable
services such as "Instagram (Social Media)" or "YouTube (Video)".
"""
import ipaddress

SOCIAL_CATEGORIES = {"Social Media", "Messaging", "Video", "Music"}

# Background telemetry / ad / captive-portal domains that are not "websites a
# person visited". Used only to pick the headline "last visited website".
_TRACKER_DOMAINS = {
    "doubleclick.net", "googleadservices.com", "googlesyndication.com",
    "googletagmanager.com", "google-analytics.com", "googletagservices.com",
    "gstatic.com", "gvt1.com", "gvt2.com", "clarity.ms",
    "scorecardresearch.com", "adnxs.com", "criteo.com", "criteo.net",
    "taboola.com", "outbrain.com", "quantserve.com", "moatads.com",
    "amazon-adsystem.com", "adsrvr.org", "pubmatic.com", "rubiconproject.com",
    "hotjar.com", "segment.io", "mixpanel.com", "amplitude.com",
    "app-measurement.com", "crashlytics.com", "applovin.com",
    "msftconnecttest.com", "msftncsi.com", "captive.apple.com",
    "detectportal.firefox.com", "incoming.telemetry.mozilla.org",
    "telemetry.mozilla.org", "events.data.microsoft.com",
    "settings-win.data.microsoft.com", "watson.telemetry.microsoft.com",
}

# Common two-part public suffixes (so www.bbc.co.uk -> bbc.co.uk, not co.uk).
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.in", "net.in", "org.in", "ac.in", "gov.in", "nic.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz", "co.za", "org.za",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.tr",
    "com.sg", "com.my", "co.id", "or.id", "co.th", "in.th", "com.ph",
    "com.vn", "com.pk", "com.bd", "com.ng", "co.ke", "com.eg", "com.sa",
    "com.tw", "com.hk", "com.cn", "com.ua", "co.kr", "or.kr",
}

_DEFS = [
    # --- Social media ---
    ("Facebook", "Social Media", ["facebook.com", "fb.com", "fbcdn.net", "facebook.net",
                                  "fbsbx.com", "m.facebook.com", "mbasic.facebook.com"]),
    ("Instagram", "Social Media", ["instagram.com", "cdninstagram.com", "instagr.am"]),
    ("Threads", "Social Media", ["threads.net", "threads.com"]),
    ("Bluesky", "Social Media", ["bsky.app", "bsky.network", "bsky.social"]),
    ("Mastodon", "Social Media", ["mastodon.social", "mastodon.online", "joinmastodon.org"]),
    ("TikTok", "Social Media", ["tiktok.com", "tiktokcdn.com", "tiktokv.com",
                                "byteoversea.com", "musical.ly", "ibytedtos.com",
                                "tiktokcdn-us.com", "ttwstatic.com"]),
    ("X (Twitter)", "Social Media", ["x.com", "twitter.com", "t.co", "twimg.com",
                                     "twitter.co", "twttr.com"]),
    ("Snapchat", "Social Media", ["snapchat.com", "sc-cdn.net", "snapkit.com", "snap.com"]),
    ("Reddit", "Social Media", ["reddit.com", "redd.it", "redditmedia.com",
                                "redditstatic.com", "reddit-inc.com"]),
    ("LinkedIn", "Social Media", ["linkedin.com", "licdn.com", "lnkd.in"]),
    ("Pinterest", "Social Media", ["pinterest.com", "pinimg.com", "pin.it"]),
    ("Tumblr", "Social Media", ["tumblr.com"]),
    # --- Messaging ---
    ("WhatsApp", "Messaging", ["whatsapp.com", "whatsapp.net", "wa.me", "whatsappcdn.net",
                               "whatsappbrand.com"]),
    ("Messenger", "Messaging", ["messenger.com", "messenger.net"]),
    ("Telegram", "Messaging", ["telegram.org", "t.me", "telegram.me", "telesco.pe",
                               "telegram-cdn.org"]),
    ("Signal", "Messaging", ["signal.org", "signal.me", "signal.art"]),
    ("Discord", "Messaging", ["discord.com", "discord.gg", "discordapp.com",
                              "discordapp.net", "discordcdn.com"]),
    ("WeChat", "Messaging", ["wechat.com", "weixin.qq.com", "wx.qq.com"]),
    ("Viber", "Messaging", ["viber.com", "viber.me"]),
    ("Line", "Messaging", ["line.me", "line-apps.com", "line-scdn.net"]),
    # --- Video / Music ---
    ("YouTube", "Video", ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
                          "yt3.ggpht.com", "youtube-nocookie.com", "ytstatic.com",
                          "ggpht.com"]),
    ("Netflix", "Video", ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com"]),
    ("Prime Video", "Video", ["primevideo.com", "aiv-cdn.net", "pv-cdn.net"]),
    ("Disney+ Hotstar", "Video", ["hotstar.com", "hotstarext.com", "disneyplus.com",
                                   "bamgrid.com", "dssott.com", "jiohotstar.com"]),
    ("Hulu", "Video", ["hulu.com", "huluim.com"]),
    ("Crunchyroll", "Video", ["crunchyroll.com", "vrv.co"]),
    ("ZEE5", "Video", ["zee5.com"]),
    ("SonyLIV", "Video", ["sonyliv.com"]),
    ("JioCinema", "Video", ["jiocinema.com"]),
    ("Twitch", "Video", ["twitch.tv", "ttvnw.net", "jtvnw.net"]),
    ("Vimeo", "Video", ["vimeo.com", "vimeocdn.com"]),
    ("Spotify", "Music", ["spotify.com", "scdn.co", "spotifycdn.com"]),
    ("SoundCloud", "Music", ["soundcloud.com", "sndcdn.com"]),
    # --- Search / portals ---
    ("Google", "Search / Portal", ["google.com", "googleapis.com", "gstatic.com",
                                   "googleusercontent.com", "googlesyndication.com",
                                   "googleadservices.com", "googletagmanager.com",
                                   "gmail.com", "googlemail.com", "goo.gl"]),
    ("Bing", "Search / Portal", ["bing.com", "bing.net"]),
    ("Yahoo", "Search / Portal", ["yahoo.com", "yimg.com", "yahoodns.net"]),
    ("DuckDuckGo", "Search / Portal", ["duckduckgo.com"]),
    ("Yandex", "Search / Portal", ["yandex.com", "yandex.ru", "ya.ru"]),
    # --- AI ---
    ("ChatGPT (OpenAI)", "AI", ["openai.com", "chatgpt.com", "oaistatic.com",
                                 "oaiusercontent.com"]),
    ("Claude (Anthropic)", "AI", ["anthropic.com", "claude.ai", "claudeusercontent.com"]),
    ("Google Gemini", "AI", ["gemini.google.com", "bard.google.com", "aistudio.google.com"]),
    ("DeepSeek", "AI", ["deepseek.com"]),
    ("Perplexity", "AI", ["perplexity.ai"]),
    # --- Developer / work ---
    ("GitHub", "Developer / Work", ["github.com", "githubusercontent.com",
                                     "githubassets.com", "github.io"]),
    ("GitLab", "Developer / Work", ["gitlab.com", "gitlab.io"]),
    ("Stack Overflow", "Developer / Work", ["stackoverflow.com", "stackexchange.com",
                                             "sstatic.net"]),
    ("Slack", "Developer / Work", ["slack.com", "slack-edge.com", "slackcdn.com"]),
    ("Zoom", "Developer / Work", ["zoom.us", "zoom.com", "zoomgov.com"]),
    ("Microsoft Teams", "Developer / Work", ["teams.microsoft.com", "teams.live.com"]),
    ("Notion", "Developer / Work", ["notion.so", "notion.com", "notion.site"]),
    # --- Cloud / storage ---
    ("Google Drive", "Cloud / Storage", ["drive.google.com", "docs.google.com",
                                          "sheets.google.com", "slides.google.com"]),
    ("Dropbox", "Cloud / Storage", ["dropbox.com", "dropboxusercontent.com",
                                     "dropboxapi.com"]),
    ("OneDrive", "Cloud / Storage", ["onedrive.live.com", "1drv.ms", "sharepoint.com"]),
    ("iCloud", "Cloud / Storage", ["icloud.com", "icloud-content.com"]),
    ("MEGA", "Cloud / Storage", ["mega.nz", "mega.co.nz"]),
    ("AWS", "Cloud / Storage", ["amazonaws.com", "cloudfront.net"]),
    # --- Shopping ---
    ("Amazon", "Shopping", ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de",
                             "amazon.fr", "amazon.co.jp", "amazon.ca", "amazon.es",
                             "amazon.it", "amazon.sg", "amazon.ae", "amazonservices.com"]),
    ("eBay", "Shopping", ["ebay.com", "ebayimg.com", "ebaystatic.com"]),
    ("AliExpress", "Shopping", ["aliexpress.com", "alicdn.com", "alibaba.com"]),
    ("Flipkart", "Shopping", ["flipkart.com", "fkrt.it"]),
    ("Shopee", "Shopping", ["shopee.com", "shopee.sg", "shopee.co.id", "shopee.co.th",
                             "shopee.ph", "shopee.vn", "shopee.com.my", "shopee.tw"]),
    ("Lazada", "Shopping", ["lazada.com", "lazada.sg", "lazada.co.th", "lazada.co.id",
                             "lazada.com.my", "lazada.com.ph", "lazada.vn"]),
    # --- Gaming / design ---
    ("Steam", "Gaming", ["steampowered.com", "steamstatic.com", "steamcommunity.com",
                          "steamcontent.com"]),
    ("Roblox", "Gaming", ["roblox.com", "rbxcdn.com"]),
    ("Epic Games", "Gaming", ["epicgames.com", "unrealengine.com", "fortnite.com"]),
    ("Canva", "Design", ["canva.com", "canva.cn"]),
    ("Figma", "Design", ["figma.com", "figmausercontent.com"]),
    # --- Platforms ---
    ("Apple", "Tech / Platform", ["apple.com", "mzstatic.com", "cdn-apple.com",
                                   "apple-dns.net", "aaplimg.com"]),
    ("Microsoft", "Tech / Platform", ["microsoft.com", "live.com", "outlook.com",
                                       "msn.com", "office.com", "office365.com",
                                       "windowsupdate.com", "msftconnecttest.com",
                                       "msftncsi.com", "microsoftonline.com"]),
    ("Wikipedia", "Reference", ["wikipedia.org", "wikimedia.org", "w.wiki"]),
]

_SUFFIX = {}
for _service, _category, _domains in _DEFS:
    for _d in _domains:
        _SUFFIX[_d] = (_service, _category)
_ORDERED = sorted(_SUFFIX.items(), key=lambda kv: len(kv[0]), reverse=True)


def classify(domain):
    """Return (service, category) for a domain, or (None, None) if unknown."""
    if not domain:
        return None, None
    d = str(domain).lower().strip().rstrip(".")
    for suffix, val in _ORDERED:
        if d == suffix or d.endswith("." + suffix):
            return val
    return None, None


def base_domain(domain):
    """Return the readable website domain (e.g. graph.instagram.com -> instagram.com)."""
    d = str(domain or "").lower().strip().rstrip(".")
    if not d:
        return ""
    # IP literals and single-label names stay unchanged.
    try:
        ipaddress.ip_address(d)
        return d
    except ValueError:
        pass
    parts = [p for p in d.split(".") if p]
    if len(parts) <= 2:
        return d
    last2 = ".".join(parts[-2:])
    if last2 in _MULTI_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def is_technical_domain(domain):
    """True for network plumbing names (mDNS, reverse DNS, SSDP) that are not websites."""
    d = str(domain or "").lower().strip().rstrip(".")
    if not d:
        return True
    if d == "localhost" or d.endswith((".local", ".lan", ".home", ".internal",
                                       ".arpa", ".localhost")):
        return True
    if d.startswith("_") or "._tcp" in d or "._udp" in d or "._dns-sd" in d:
        return True
    if ":" in d or " " in d:
        return True
    if "." not in d:
        return True
    return False


def describe(domain):
    """Classify a hostname and return readable display fields."""
    host = str(domain or "").lower().strip().rstrip(".")
    base = base_domain(host)
    service, category = classify(host)
    return {
        "host": host,
        "domain": base,
        "service": service or "Other website",
        "category": category or "Other",
        "known": bool(service),
    }


def is_tracker(domain):
    """True for background ad/telemetry/captive-portal domains."""
    d = str(domain or "").lower().strip().rstrip(".")
    if not d:
        return False
    return any(d == t or d.endswith("." + t) for t in _TRACKER_DOMAINS)


def is_randomized_mac(mac):
    """True if the MAC has the locally-administered bit set (randomized/privacy MAC)."""
    try:
        first = int(str(mac).split(":")[0], 16)
        return bool(first & 0x02)
    except Exception:
        return False
