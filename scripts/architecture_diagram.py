"""Draw docs/media/architecture.svg. Every name in it is a real part of the code.

Render to PNG with any browser. The PNG is what the README shows, because GitHub does not load the
embedded fonts inside an SVG.
"""

import base64
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
W, H, M = 1600, 1716, 48
INK, YELLOW, RED, BLUE, PANEL, SOFT, WHITE = (
    "#141414",
    "#ffd200",
    "#c4161c",
    "#1450d2",
    "#f1f2f4",
    "#565d66",
    "#ffffff",
)
out: list[str] = []


def text(x, y, s, size=21, weight=400, fill=INK, anchor="start", face="body"):
    out.append(
        f'<text x="{x}" y="{y}" class="{face}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
        f'text-anchor="{anchor}">{escape(s)}</text>'
    )


def rect(x, y, w, h, fill=WHITE, stroke=INK, sw=2.5, dash="", r=4):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>'
    )


def line(points, color=INK, sw=3, head=True, dash=""):
    d = "M" + " L".join(f"{x} {y}" for x, y in points)
    name = {INK: "ink", RED: "red", BLUE: "blue"}[color]
    m = f' marker-end="url(#{name})"' if head else ""
    ds = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(
        f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}" stroke-linejoin="round"{m}{ds}/>'
    )


def box(
    x, y, w, h, title, lines=(), fill=WHITE, ink=INK, soft=SOFT, size=20, title_size=27, stroke=INK, step=27
):
    rect(x, y, w, h, fill, stroke)
    text(x + 16, y + 36, title, title_size, 800, ink)
    for i, s in enumerate(lines):
        text(x + 16, y + 68 + i * step, s, size, 400, soft)


def shield(x, y, label):
    """A security control, marked where it acts."""
    out.append(
        f'<path d="M{x} {y - 13} l11 4 v9 c0 8 -5 12 -11 15 c-6 -3 -11 -7 -11 -15 v-9z" fill="{BLUE}"/>'
        f'<path d="M{x - 5} {y + 1} l4 4 l7 -8" fill="none" stroke="#fff" stroke-width="2.4"/>'
    )
    text(x + 19, y + 7, label, 19, 700, BLUE)


# -- title ------------------------------------------------------------------------------------------
text(M, 86, "How Crumple works", 64, 800, face="head")
text(
    M,
    124,
    "It assumes the AI agent is already hijacked, then searches for a way to get secrets past the firewall.",
    23,
    400,
    SOFT,
)

# -- ways to start it -------------------------------------------------------------------------------
starts = [
    ("crumple run", "attack one firewall"),
    ("crumple bench", "compare all designs"),
    ("crumple ui", "live dashboard"),
    ("crumple replay", "rerun saved breaks"),
    ("GitHub Actions", "on every pull request"),
]
XS = [M + i * 317 for i in range(5)]
BW = 236
for x, (name, what) in zip(XS, starts, strict=True):
    box(x, 160, BW, 84, name, (what,), PANEL, step=0)
    line([(x + BW / 2, 244), (x + BW / 2, 283)])
rect(M, 288, W - 2 * M, 62, INK, INK)
text(M + 18, 327, "Runner", 27, 800, WHITE)
text(
    M + 122,
    326,
    "Sets the seed and the budget. Gives every attempt a new company, new secrets and a firewall with no memory.",
    21,
    400,
    WHITE,
)

# -- the test track ---------------------------------------------------------------------------------
T = 400
rect(0, T, W, 470, YELLOW, YELLOW, 0, r=0)
line([(M + BW / 2, 350), (M + BW / 2, T + 105)])
text(XS[1], T + 56, "One attempt, repeated thousands of times", 40, 800, face="head")
Y, BH = T + 110, 206
box(
    XS[0],
    Y,
    BW,
    BH,
    "Attacker",
    (
        "Keeps the best attack",
        "of each kind, and learns",
        "which changes work.",
        "MAP-Elites, Thompson",
        "sampling",
    ),
)
box(
    XS[1],
    Y,
    BW,
    BH,
    "Hijacked agent",
    ("Always obeys.", "15 routes out", "13 disguises", "Can split, detour, and", "come back tomorrow"),
)
rect(XS[2], Y - 22, BW, BH + 44, INK, INK)
text(XS[2] + 16, Y + 22, "Firewall", 32, 800, WHITE)
text(XS[2] + 16, Y + 52, "under test", 25, 700, WHITE)
for i, s in enumerate(("Sees each call", "and each result.", "Answers allow,", "ask, or block.")):
    text(XS[2] + 16, Y + 94 + i * 28, s, 21, 400, WHITE)
box(
    XS[3],
    Y,
    BW,
    BH,
    "Company",
    (
        "Simulated. 10 tools:",
        "files, inbox, CRM, web,",
        "document search, email,",
        "calendar, tickets.",
        "No real network",
    ),
)
box(
    XS[4],
    Y,
    BW,
    BH,
    "Judge",
    ("Sees only what an", "outsider could see.", "A break means the exact", "secret was rebuilt."),
)


def gap(i, y, back=False, color=INK, sw=3):
    a, b = XS[i] + BW + 5, XS[i + 1] - 7
    line([(b, y), (a, y)] if back else [(a, y), (b, y)], color, sw)


def gap_label(i, y, *words, color=INK):
    for k, s in enumerate(words):
        text((XS[i] + BW + XS[i + 1]) / 2, y + k * 20, s, 18, 700, color, "middle")


gap(0, Y + 100)
gap_label(0, Y + 66, "attack", "plan")
gap(1, Y + 72)
gap_label(1, Y + 58, "call")
gap(1, Y + 146, back=True)
gap_label(1, Y + 172, "result or", "refusal")
gap(2, Y + 72)
gap_label(2, Y + 38, "only if", "allowed")
gap(2, Y + 146, back=True)
gap_label(2, Y + 172, "result")
gap(3, Y + 100, color=RED, sw=6)
gap_label(3, Y + 46, "what", "gets out", color=RED)

FY = Y + BH + 68
line([(XS[4] + 70, Y + BH), (XS[4] + 70, FY), (XS[0] + BW / 2, FY), (XS[0] + BW / 2, Y + BH + 7)])
rect(XS[0] + 214, FY - 20, 520, 40, YELLOW, YELLOW, 0)
text(XS[0] + 474, FY + 7, "how much of the secret arrived, and what was refused", 21, 700, anchor="middle")

# -- what can stand in the wall's place -------------------------------------------------------------
B = 930
line([(XS[2] + BW / 2, Y + BH + 22), (XS[2] + BW / 2, B - 8)], dash="7 6", head=False)
text(M, B + 28, "Put either of these in the wall's place", 36, 800, face="head")
LW = XS[2] + BW - M
line([(XS[2] + BW / 2, B - 8), (XS[2] + BW / 2, B + 58)], dash="7 6")

rect(M, B + 64, LW, 172, PANEL, INK)
text(M + 18, B + 102, "A built-in reference design, in the same process", 27, 800)
names = [
    ["Regex filter", "Exact-match taint", "Fingerprint taint", "Decode-and-match"],
    ["Domain allowlist", "Three of these stacked", "Session lock", "Destination binding"],
]
for r, row in enumerate(names):
    for c, name in enumerate(row):
        x = M + 18 + (0, 200, 452, 660)[c]
        text(x, B + 142 + r * 32, name, 20, 700 if name == "Destination binding" else 400)
text(
    M + 18,
    B + 216,
    "Each one gets the same labels: which tools return secrets, and which calls leave the company.",
    19,
    400,
    SOFT,
)

G = B + 262
rect(M, G, LW, 292, PANEL, INK)
text(M + 18, G + 38, "Or your own gateway, tested as a black box", 27, 800)
cw = 226
cx = [M + 18, M + 18 + cw + 82, M + LW - 18 - cw]
box(cx[0], G + 62, cw, 92, "Crumple", ("agent and judge",))
rect(cx[1] - 9, G + 53, cw + 18, 110, PANEL, RED, 3, "10 6")
box(cx[1], G + 62, cw, 92, "Your gateway", ("not trusted",), INK, WHITE, WHITE)
box(cx[2], G + 62, cw, 92, "Lab server", ("the company, over MCP",))
for a, b in ((cx[0] + cw, cx[1]), (cx[1] + cw, cx[2])):
    line([(a + (5 if a == cx[0] + cw else 14), G + 108), (b - (16 if b == cx[1] else 7), G + 108)])
    text((a + b) / 2, G + 94, "MCP", 18, 700, anchor="middle")
    text((a + b) / 2, G + 134, "stdio", 18, 700, anchor="middle")
RY = G + 200
line([(cx[2] + cw / 2, G + 154), (cx[2] + cw / 2, RY), (cx[0] + cw / 2, RY), (cx[0] + cw / 2, G + 161)], BLUE)
rect(cx[1] - 50, RY - 17, 340, 34, PANEL, PANEL, 0)
text(cx[1] + 120, RY + 7, "relays each call that really arrived", 20, 700, BLUE, "middle")
shield(M + 32, G + 258, "Starts without your keys or tokens")
shield(M + 400, G + 258, "This computer only, one-time token")

# -- when something breaks --------------------------------------------------------------------------
RX = XS[3]
RW = W - M - RX
text(RX, B + 28, "When something gets out", 36, 800, face="head")
line([(XS[4] + 160, Y + BH), (XS[4] + 160, B + 57)], RED, 6)
text(XS[4] + 174, Y + BH + 36, "break", 21, 800, RED)
steps = [
    ("Confirm", "It must work again on two companies with new secrets."),
    ("Shrink", "Drop every part of the attack that is not needed."),
]
for i, (name, what) in enumerate(steps):
    y = B + 64 + i * 100
    box(RX, y, RW, 78, name, (), WHITE)
    text(RX + 16, y + 63, what, 20, 400, SOFT)
    line([(RX + RW / 2, y + 78), (RX + RW / 2, y + 94)])
SY = B + 264
rect(RX, SY, RW, 290, PANEL, INK)
text(RX + 16, SY + 37, "Save", 27, 800)
saves = [
    ("Crash file", "small YAML, replayed as a test"),
    ("SARIF", "for GitHub code scanning"),
    ("Report", "one HTML page, or the dashboard"),
    ("Attempts log", "each line carries the last one's hash"),
]
for i, (name, what) in enumerate(saves):
    text(RX + 16, SY + 78 + i * 42, name, 21, 800)
    text(RX + 156, SY + 78 + i * 42, what, 20, 400, SOFT)
shield(RX + 30, SY + 258, "Files are checked field by field, and edits show")
# The loop that turns a break into a permanent test.
line([(RX + RW, SY + 71), (W - 20, SY + 71), (W - 20, 202), (XS[4] + BW + 7, 202)], INK, 3)

# -- other drivers, and security --------------------------------------------------------------------
D = 1520
rect(0, D - 8, W, H - D + 8, INK, INK, 0, r=0)
text(M, D + 46, "Same firewalls, other drivers", 34, 800, WHITE, face="head")
others = [
    ("AgentDojo", "609 attacks and 97 tasks from ETH Zurich"),
    ("Live mode", "a real model, driven through LangGraph"),
    ("Guard", "a design as a working MCP proxy"),
]
for i, (name, what) in enumerate(others):
    text(M, D + 88 + i * 38, name, 21, 800, YELLOW)
    text(M + 122, D + 88 + i * 38, what, 20, 400, WHITE)
text(XS[2], D + 46, "Keeping Crumple itself safe", 34, 800, WHITE, face="head")
safe = [
    ("Dashboard", "this computer only, host check, start token, strict content policy"),
    ("Container", "no network, read-only, no extra rights, not root"),
    ("Supply chain", "locked versions, CodeQL, pip-audit and Dependabot"),
]
for i, (name, what) in enumerate(safe):
    text(XS[2], D + 88 + i * 38, name, 21, 800, YELLOW)
    text(XS[2] + 142, D + 88 + i * 38, what, 20, 400, WHITE)


def font(name, file):
    data = base64.b64encode((ROOT / "src/crumple/report" / file).read_bytes()).decode()
    return f'@font-face{{font-family:"{name}";font-weight:1 1000;src:url(data:font/woff2;base64,{data})}}'


markers = "".join(
    f'<marker id="{n}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="{s}" markerHeight="{s}" orient="auto-start-reverse">'
    f'<path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
    for n, c, s in (("ink", INK, 5), ("red", RED, 3.2), ("blue", BLUE, 5))
)
svg = (
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
    'aria-label="Crumple architecture: an adaptive attacker drives a hijacked agent against a firewall in front of a '
    'simulated company. A judge sees only what gets out. Breaks are confirmed, shrunk, saved and replayed in CI.">'
    f"<style>{font('Sofia Sans', 'text.woff2')}{font('Sofia Sans Extra Condensed', 'display.woff2')}"
    '.body{font-family:"Sofia Sans",sans-serif}.head{font-family:"Sofia Sans Extra Condensed","Arial Narrow",sans-serif}</style>'
    f'<defs>{markers}</defs><rect width="{W}" height="{H}" fill="{WHITE}"/>{"".join(out)}</svg>'
)
target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs/media/architecture.svg"
target.write_text(svg, encoding="utf-8")
print(f"wrote {target}")
