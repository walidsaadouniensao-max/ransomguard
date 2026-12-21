"""Owner: C. HTML pieces of the dashboard: the top bar chips, the incident banner, the
"what tripped" bars, the host and alert lists. Pure functions that return HTML strings (no
Streamlit), so they are easy to test. Every value that comes from the engine or the VM goes
through esc().

Look: dark and incident first. The banner at the top of the Overview carries the current
attack (how bad, how fast it was caught, where the response stands); the panels below stay
quiet. Colours always come with a word, never alone:
  red     alarm      High or Critical alert, canary touched, a step failed, no signal
  amber   caution    Medium alert, a rule tripped, a step on its way, model off
  green   normal     agent reporting, host clear
  blue    held       containment in place: a step done, host contained or isolated
  violet  the app    selected page, buttons, the risk line
"""
import html
from typing import Optional

from dashboard.metrics import ACTIVE, clock_note, format_age, format_span

CSS = """
<style>
:root {
  --rg-bg: #121418; --rg-bar: #16191e; --rg-panel: #1a1d23; --rg-card: #20242b; --rg-line: #2c303a;
  --rg-grid: #262a33; --rg-ink: #e7e9ee; --rg-dim: #a3aab7; --rg-mute: #8b93a1; --rg-violet: #8b9cff;
  --rg-ok: #34d399; --rg-warn: #fbbf24; --rg-alarm: #f87171; --rg-held: #60a5fa;
  --rg-ok-text: #6ee7b7; --rg-warn-text: #fcd34d; --rg-alarm-text: #fca5a5; --rg-held-text: #93c5fd;
}
header[data-testid="stHeader"], header[data-testid="stHeader"] * {background: transparent; pointer-events: none;}
header[data-testid="stHeader"] :is(button, a, [role="button"]),
header[data-testid="stHeader"] :is(button, a, [role="button"]) * {pointer-events: auto;}
[data-testid="stMainBlockContainer"] {max-width: 1280px; padding: 0 2rem 2rem !important;}
[data-testid="stMarkdownContainer"]:has(> [class^="rg-"]) {margin-bottom: 0;}
.rg-rule {border-top: 1px solid var(--rg-grid); margin: 4px 0;}
.rg-sr {position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap;}
[data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primary"] p {color: #10131a; font-weight: 600;}

/* top bar: logo, pages, engine chips. Sticky, full width, under Streamlit's menu button */
.st-key-rg-top {position: sticky; top: 0; z-index: 999989; background: var(--rg-bar); margin-bottom: 10px;
  box-shadow: 0 0 0 100vmax var(--rg-bar), 0 1px 0 100vmax var(--rg-grid); clip-path: inset(-40px -100vmax -1px);}
.rg-logo {display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 20px; letter-spacing: -.01em;
  color: var(--rg-ink); white-space: nowrap;}
.rg-logo i {width: 22px; height: 22px; border-radius: 6px; background: var(--rg-violet); flex: none;
  -webkit-mask: radial-gradient(circle at 50% 50%, transparent 4px, #000 5px);
  mask: radial-gradient(circle at 50% 50%, transparent 4px, #000 5px);}
.st-key-page [data-testid="stRadioGroup"] {gap: 0 26px !important; flex-wrap: nowrap;}
.st-key-page [data-testid="stRadioOption"] {display: flex; margin: 0; padding: 0 2px; height: 62px; align-items: center;
  cursor: pointer; background: transparent;}
.st-key-page [data-testid="stRadioOption"] > div > div:not([data-testid]) {display: none;}
.st-key-page [data-testid="stRadioOption"] p {font-size: 15px; font-weight: 500; color: var(--rg-mute); margin: 0;
  white-space: nowrap;}
.st-key-page [data-testid="stRadioOption"]:hover p {color: var(--rg-ink);}
.st-key-page [data-testid="stRadioOption"][data-selected="true"] {box-shadow: inset 0 -2px 0 var(--rg-violet);}
.st-key-page [data-testid="stRadioOption"][data-selected="true"] p {color: var(--rg-ink);}
.st-key-page [data-testid="stRadioOption"][data-focus-visible="true"] {outline: 2px solid var(--rg-violet);
  outline-offset: -4px; border-radius: 6px;}
.rg-chips {display: flex; gap: 8px 10px; justify-content: flex-end; align-items: center; flex-wrap: wrap;}
.rg-chip {display: inline-flex; align-items: center; gap: 7px; font-size: 13px; line-height: 1; white-space: nowrap;
  padding: 6px 11px; border-radius: 999px; background: #1d2026; border: 1px solid var(--rg-line); color: #c3c8d2;}
.rg-chip i {width: 8px; height: 8px; border-radius: 50%; background: var(--rg-mute); flex: none;}
.rg-chip.is-ok i {background: var(--rg-ok);} .rg-chip.is-warn i {background: var(--rg-warn);}
.rg-chip.is-alarm i {background: var(--rg-alarm);} .rg-chip.is-alarm {color: var(--rg-alarm-text);}
.rg-chip.is-time {background: transparent; border-color: transparent; color: var(--rg-mute); padding-right: 0;}

/* panels (containers whose key starts with rg-panel) and the banner */
[class*="st-key-rg-panel"] {background: var(--rg-panel); border: 1px solid var(--rg-line); border-radius: 12px;
  padding: 18px 20px 20px; gap: 12px;}
.st-key-rg-row [data-testid="stColumn"] > [data-testid="stVerticalBlock"] > [data-testid="stLayoutWrapper"]
  {flex: 1 1 auto;}
.st-key-rg-row [data-testid="stLayoutWrapper"] > [class*="st-key-rg-panel"] {height: 100%;}
.rg-ph {display: flex; justify-content: space-between; align-items: baseline; gap: 4px 16px; flex-wrap: wrap;}
.rg-ph b {font-size: 16px; font-weight: 600; color: var(--rg-ink);}
.rg-ph small {font-size: 13px; color: var(--rg-mute);}
.rg-ph.is-sub {margin-top: 14px;}
[class*="st-key-rg-banner"] {background: var(--rg-panel); border: 1px solid var(--rg-line); border-radius: 12px;
  padding: 22px 26px 22px 32px; gap: 18px; box-shadow: inset 6px 0 0 var(--rg-tone);}
.st-key-rg-banner-alarm {--rg-tone: var(--rg-alarm);} .st-key-rg-banner-warn {--rg-tone: var(--rg-warn);}
.st-key-rg-banner-ok {--rg-tone: var(--rg-ok);} .st-key-rg-banner-held {--rg-tone: var(--rg-held);}
.st-key-rg-banner-mute {--rg-tone: #4a5060;}
.rg-bn {--rg-tone-text: var(--rg-dim);}
.rg-bn.is-alarm {--rg-tone-text: var(--rg-alarm-text);} .rg-bn.is-warn {--rg-tone-text: var(--rg-warn-text);}
.rg-bn.is-ok {--rg-tone-text: var(--rg-ok-text);} .rg-bn.is-held {--rg-tone-text: var(--rg-held-text);}
.rg-bn-row {display: flex; justify-content: space-between; align-items: flex-start; gap: 18px 40px; flex-wrap: wrap;}
.rg-bn-text {flex: 1 1 420px; min-width: 0;}
.rg-kicker {font-size: 13px; font-weight: 600; color: var(--rg-tone-text);}
.rg-headline {font-size: 30px; line-height: 1.2; font-weight: 600; letter-spacing: -.01em; color: var(--rg-ink);
  margin: 4px 0 8px; overflow-wrap: anywhere;}
.rg-bn-sub {font-size: 14px; line-height: 1.5; color: var(--rg-dim); overflow-wrap: anywhere;}
.rg-readouts {display: flex; gap: 34px; text-align: right;}
.rg-readouts b {display: block; font-size: 34px; line-height: 1.1; font-weight: 600; color: var(--rg-ink);
  font-variant-numeric: tabular-nums; white-space: nowrap;}
.rg-readouts b.is-none {font-size: 22px; line-height: 1.6; color: var(--rg-mute); font-weight: 500;}
.rg-readouts span {font-size: 13px; color: var(--rg-dim);}
.rg-steps {display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-top: 22px;}
.rg-st {display: flex; gap: 12px; align-items: center; padding: 12px 14px; border-radius: 10px;
  background: var(--rg-card); min-width: 0;}
.rg-st-icon {width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; flex: none;
  background: var(--rg-line); color: var(--rg-dim);}
.rg-st b {display: block; font-size: 15px; font-weight: 600; color: var(--rg-ink);}
.rg-st-text {display: block; font-size: 13px; line-height: 1.35; color: var(--rg-dim); overflow-wrap: anywhere;}
.rg-st.is-done .rg-st-icon {background: var(--rg-held); color: #0f1522;}
.rg-st.is-moving .rg-st-icon {background: var(--rg-warn); color: #1f1600;}
.rg-st.is-moving .rg-st-text {color: var(--rg-warn-text);}
.rg-st.is-failed {background: rgba(248,113,113,.12);}
.rg-st.is-failed .rg-st-icon {background: var(--rg-alarm); color: #1a0d0d;}
.rg-st.is-failed .rg-st-text {color: var(--rg-alarm-text);}
.rg-st.is-idle {background: transparent; box-shadow: inset 0 0 0 1px var(--rg-line);}
.rg-st.is-idle .rg-st-icon {background: transparent; box-shadow: inset 0 0 0 1px var(--rg-line);}
.rg-st.is-idle b {color: var(--rg-dim);} .rg-st.is-idle .rg-st-text {color: var(--rg-mute);}

/* what tripped: one bar per rule, the tick is the rule's limit */
.rg-sigs {display: flex; flex-direction: column;}
.rg-sig {display: grid; grid-template-columns: minmax(150px, 200px) minmax(80px, 1fr) minmax(104px, auto);
  align-items: center; gap: 14px; padding: 5px 0; font-size: 14px; color: var(--rg-mute);}
.rg-sig.is-hot {color: var(--rg-ink);}
.rg-track {position: relative; height: 8px; border-radius: 4px; background: var(--rg-grid);}
.rg-track i {position: absolute; left: 0; top: 0; bottom: 0; border-radius: 4px; background: var(--rg-warn);}
.rg-track i.is-alarm {background: var(--rg-alarm);}
.rg-track em {position: absolute; top: -4px; bottom: -4px; width: 2px; margin-left: -1px; border-radius: 1px;
  background: #c3c8d2;}
.rg-track.is-off {background: repeating-linear-gradient(135deg, #2c303a 0 5px, #1f2229 5px 8px);}
.rg-sig-val {text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums;}
.rg-sig-val small {font-size: 13px; color: var(--rg-mute);}
.rg-note {font-size: 13px; line-height: 1.5; color: var(--rg-mute); margin-top: 6px;}

/* hosts and open alerts */
.rg-list {display: flex; flex-direction: column;}
.rg-item {display: grid; grid-template-columns: 10px minmax(0, 1fr) auto; gap: 12px; align-items: center;
  padding: 10px 0; border-bottom: 1px solid var(--rg-grid);}
.rg-item:last-child {border-bottom: 0; padding-bottom: 0;}
.rg-item b {display: block; font-weight: 600; color: var(--rg-ink); overflow-wrap: anywhere;}
.rg-item span {display: block; font-size: 13px; line-height: 1.45; color: var(--rg-mute); overflow-wrap: anywhere;}
.rg-item span.is-warn {color: var(--rg-warn-text);}
.rg-dot {width: 10px; height: 10px; border-radius: 50%; background: #4a5060;}
.rg-dot.is-ok {background: var(--rg-ok);} .rg-dot.is-warn {background: var(--rg-warn);}
.rg-dot.is-alarm {background: var(--rg-alarm);} .rg-dot.is-held {background: var(--rg-held);}
.rg-tag {display: inline-block; font-size: 13px; font-weight: 600; line-height: 1.2; padding: 4px 10px;
  border-radius: 999px; white-space: nowrap; background: var(--rg-grid); color: var(--rg-dim);}
.rg-tag.is-ok {background: rgba(52,211,153,.14); color: var(--rg-ok-text);}
.rg-tag.is-warn {background: rgba(251,191,36,.14); color: var(--rg-warn-text);}
.rg-tag.is-alarm {background: rgba(248,113,113,.14); color: var(--rg-alarm-text);}
.rg-tag.is-held {background: rgba(96,165,250,.15); color: var(--rg-held-text);}
.rg-tag.is-isolated {box-shadow: inset 0 0 0 1px var(--rg-held);}

.rg-empty {border: 1px dashed var(--rg-line); border-radius: 10px; padding: 14px 16px; color: var(--rg-dim);
  font-size: 14px; line-height: 1.5;}
.rg-sentence {font-size: 15px; line-height: 1.6; color: var(--rg-dim);}
.rg-sentence b {color: var(--rg-ink); font-weight: 600;}
.rg-title {font-size: 22px; font-weight: 600; letter-spacing: -.01em; color: var(--rg-ink); margin: 6px 0 2px;
  display: flex; align-items: baseline; gap: 14px; flex-wrap: wrap;}
.rg-title small {font-size: 13px; font-weight: 400; color: var(--rg-mute); letter-spacing: 0;}
.rg-foot {margin-top: 20px; font-size: 12px; line-height: 1.6; color: var(--rg-mute);}

@media (max-width: 1360px) {.st-key-rg-top {padding-right: 44px;}}
@media (max-width: 900px) {
  [data-testid="stMainBlockContainer"] {padding: 0 1rem 2rem !important;}
  .st-key-rg-top {position: relative; padding: 6px 44px 6px 0;}
  .st-key-page [data-testid="stRadioOption"] {height: 44px;}
  .st-key-page [data-testid="stRadioGroup"] {gap: 0 18px !important; overflow-x: auto;}
  .rg-chips {justify-content: flex-start;}
  [class*="st-key-rg-banner"] {padding: 18px 18px 18px 24px;}
  .rg-headline {font-size: 24px;}
  .rg-readouts {text-align: left;}
  .rg-steps {grid-template-columns: repeat(2, minmax(0, 1fr));}
  .rg-sig {grid-template-columns: minmax(0, 1fr) auto; row-gap: 6px;}
  .rg-sig .rg-track {grid-column: 1 / -1; grid-row: 2;}
}
@media (max-width: 520px) {.rg-steps {grid-template-columns: 1fr;}}
</style>
"""


def esc(value) -> str:
    return html.escape(str(value), quote=True)


LOGO = '<div class="rg-logo"><i aria-hidden="true"></i>RansomGuard</div>'


def chips(items: list[tuple[str, str, str]]) -> str:
    """Top bar status. items: (tone, text, hover text); tone: ok | warn | alarm | time."""
    out = []
    for tone, text, title in items:
        dot = "" if tone == "time" else '<i aria-hidden="true"></i>'
        out.append(f'<span class="rg-chip is-{esc(tone)}" title="{esc(title)}">{dot}{esc(text)}</span>')
    return f'<div class="rg-chips">{"".join(out)}</div>'


def head(title: str, note: str = "", sub: bool = False) -> str:
    """Title row of a panel, with a short note at the right."""
    small = f"<small>{esc(note)}</small>" if note else ""
    return (f'<div class="rg-ph{" is-sub" if sub else ""}" role="heading" aria-level="2">'
            f'<b>{esc(title)}</b>{small}</div>')


def title(text: str, note: str = "") -> str:
    """Page title, for the pages without a banner."""
    small = f"<small>{esc(note)}</small>" if note else ""
    return f'<div class="rg-title" role="heading" aria-level="1">{esc(text)}{small}</div>'


def empty(text: str) -> str:
    return f'<div class="rg-empty">{esc(text)}</div>'


def tag(text: str, tone: str, extra: str = "") -> str:
    return f'<span class="rg-tag is-{esc(tone)}{extra}">{esc(text)}</span>'


def notes(lines: list[str]) -> str:
    return "".join(f'<div class="rg-note">{esc(line)}</div>' for line in lines if line)


def sentence(text_html: str) -> str:
    """text_html must already be escaped (it may hold <b> for the numbers)."""
    return f'<div class="rg-sentence">{text_html}</div>'


def foot(lines: list[Optional[str]]) -> str:
    return f'<div class="rg-foot">{"<br>".join(esc(x) for x in lines if x)}</div>'


# ---------- hosts ----------
HOST_WORDS = {  # host_rows() status -> (word, tone)
    "OK": ("Clear", "ok"),
    "ALERT": ("Alert open", "warn"),
    "CONTAINED": ("Contained", "held"),
    "ISOLATED": ("Isolated", "held"),
    "AGENT OFFLINE": ("No signal", "alarm"),
    "NO DATA": ("Never reported", "mute"),
}


def since_last(h: dict) -> Optional[float]:
    """Seconds since the engine got the last window (older engines: since the window began)."""
    return h["received_age"] if h.get("received_age") is not None else h.get("age")


def host_why(h: dict) -> str:
    n = h.get("open_alerts") or 0
    alerts = f"{n} open alert{'s' if n != 1 else ''}"
    silent = f"No window for {format_span(since_last(h))}."
    status = h["status"]
    if status == "OK":
        return f"Last window {format_age(since_last(h))}. No open alert."
    if status == "AGENT OFFLINE":
        return f"{silent} Is the agent running?"
    if status == "NO DATA":
        return "No window received from this host yet."
    why = {"ALERT": f"{alerts}. Containment not done yet.",
           "CONTAINED": f"Suspect process stopped. {alerts}.",
           "ISOLATED": "Network cut, except the engine, SSH and the share."}.get(status, "")
    return f"{why} {silent}" if h.get("agent") == "offline" else why


def host_list(rows: list[dict]) -> str:
    """One line per host: a dot and a word for its status, why, and its addresses."""
    items = []
    for h in rows:
        text, tone = HOST_WORDS.get(h["status"], (h["status"], "mute"))
        ips = ", ".join(h.get("ips") or []) or "No IP in config"
        where = ips
        if h["agent"] == "online" and h["status"] != "OK":
            where = f"{ips}. Last window {format_age(since_last(h))}."
        clock = clock_note(h.get("clock_offset"))
        extra = " is-isolated" if h["status"] == "ISOLATED" else ""
        items.append(
            f'<div class="rg-item" role="listitem" data-status="{esc(h["status"])}">'
            f'<i class="rg-dot is-{tone}" aria-hidden="true"></i>'
            f'<div><b>{esc(h["host_id"])}</b><span>{esc(host_why(h))}</span><span>{esc(where)}</span>'
            + (f'<span class="is-warn">{esc(clock)}</span>' if clock else "")
            + f'</div>{tag(text, tone, extra)}</div>')
    return f'<div class="rg-list" role="list" aria-label="Hosts">{"".join(items)}</div>'


# ---------- alerts ----------
LEVEL_WORDS = {"LOW": ("Low", "mute"), "MEDIUM": ("Medium", "warn"), "HIGH": ("High", "alarm"),
               "CRITICAL": ("Critical", "alarm")}
ALERT_STATUS_TEXT = {"open": "Open, not contained yet", "contained": "Contained",
                     "confirmed": "Confirmed attack", "false_positive": "False positive", "released": "Released"}
KICKER_STATUS = {"open": "not contained yet", "contained": "contained", "confirmed": "confirmed by an analyst",
                 "false_positive": "marked false positive", "released": "containment released"}


def alert_tone(alert: dict) -> str:
    """Colour of an alert: its level while it is active, grey once it is closed."""
    if alert["status"] not in ACTIVE:
        return "mute"
    return LEVEL_WORDS.get(alert["level"], ("", "mute"))[1]


def headline(alert: dict) -> str:
    host, status = alert["host_id"], alert["status"]
    if status == "contained":
        return f"Suspected ransomware stopped on {host}"
    if status == "confirmed":
        return f"Ransomware attack confirmed on {host}"
    if status == "false_positive":
        return f"False positive on {host}"
    if status == "released":
        return f"Containment released on {host}"
    if alert["level"] in ("HIGH", "CRITICAL"):
        return f"Suspected ransomware on {host}"
    return f"Suspicious activity on {host}"


def process_text(alert: dict) -> str:
    t = alert.get("target") or {}
    if not t:
        return "No process to act on: network signs only"
    cmd = " ".join(str(c) for c in t.get("cmdline") or []) or t.get("name") or "process"
    if len(cmd) > 90:
        cmd = cmd[:87] + "..."
    return f'{cmd} (pid {t.get("pid")})'


ICONS = {  # 16 px line icons for the response steps
    "check": '<path d="M3.5 8.5l3 3 6-7"/>',
    "cross": '<path d="M4.5 4.5l7 7M11.5 4.5l-7 7"/>',
    "clock": '<circle cx="8" cy="8" r="5.5"/><path d="M8 5.2v3l2 1.3"/>',
    "undo": '<path d="M6.5 3.8L4 6.3l2.5 2.5"/><path d="M4.5 6.3h5a3 3 0 010 6H7"/>',
    "dash": '<path d="M5 8h6"/>',
}
STEP_LOOK = {  # ladder_steps() state -> (card tone, icon)
    "done": ("done", "check"), "undone": ("idle", "undo"), "failed": ("failed", "cross"),
    "sent": ("moving", "clock"), "queued": ("moving", "clock"),
}


def icon(name: str) -> str:
    return ('<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


def step_cards(steps: list[dict]) -> str:
    cards = []
    for s in steps:
        tone, sign = STEP_LOOK.get(s["state"], ("idle", "dash"))
        text = s["text"]
        if s["state"] == "failed" and " (" in s["detail"]:        # the hint in brackets stays on hover
            text = "Failed: " + s["detail"].split(" (")[0]
        text = text if len(text) <= 64 else text[:61].rstrip() + "..."
        cards.append(f'<div class="rg-st is-{tone}" role="listitem" title="{esc(s["detail"] or s["text"])}">'
                     f'<span class="rg-st-icon">{icon(sign)}</span>'
                     f'<div><b>{esc(s["name"])}</b><span class="rg-st-text">{esc(text)}</span></div></div>')
    return f'<div class="rg-steps" role="list" aria-label="Response">{"".join(cards)}</div>'


def readout(value: Optional[float], label_text: str, missing: str) -> str:
    if value is None:
        return f'<div><b class="is-none">{esc(missing)}</b><span>{esc(label_text)}</span></div>'
    return f'<div><b>{value:.1f} s</b><span>{esc(label_text)}</span></div>'


def alert_banner(alert: dict, opened: str, ago: str, m: dict, steps: list[dict]) -> str:
    """The incident banner: level and status, what happened where, how fast it was caught and
    stopped (m = timeline_metrics), and the four response steps."""
    level = LEVEL_WORDS.get(alert["level"], (alert["level"], "mute"))[0]
    kicker = f'{level} alert, {KICKER_STATUS.get(alert["status"], alert["status"])}'
    sub = f'{process_text(alert)}. Risk {float(alert["risk"]):.2f}. Opened {opened}, {ago}.'
    active = alert["status"] in ACTIVE
    return (f'<div class="rg-bn is-{alert_tone(alert)}"><div class="rg-bn-row"><div class="rg-bn-text">'
            f'<div class="rg-kicker">{esc(kicker)}</div>'
            f'<div class="rg-headline" role="heading" aria-level="1">{esc(headline(alert))}</div>'
            f'<div class="rg-bn-sub">{esc(sub)}</div></div>'
            f'<div class="rg-readouts">{readout(m.get("time_to_detect"), "to detect", "-")}'
            f'{readout(m.get("time_to_contain"), "to contain", "Not yet" if active else "Never")}</div></div>'
            f'{step_cards(steps)}</div>')


def state_banner(tone: str, headline_text: str, sub: str) -> str:
    """Banner when there is no open alert: all clear, no signal, nothing reported yet."""
    return (f'<div class="rg-bn is-{esc(tone)}"><div class="rg-bn-text">'
            f'<div class="rg-headline" role="heading" aria-level="1">{esc(headline_text)}</div>'
            f'<div class="rg-bn-sub">{esc(sub)}</div></div></div>')


def alert_list(alerts: list[dict], opened: dict) -> str:
    """Open alerts: level and process, host and time, risk. opened: alert_id -> time text."""
    items = []
    for a in alerts:
        level, tone = LEVEL_WORDS.get(a["level"], (a["level"], "mute"))
        what = (a.get("target") or {}).get("name") or "network signs"
        status = ALERT_STATUS_TEXT.get(a["status"], a["status"]).lower()
        risk = f'Risk {float(a["risk"]):.2f}'
        items.append(f'<div class="rg-item" role="listitem"><i class="rg-dot is-{tone}" aria-hidden="true"></i>'
                     f'<div><b>{esc(level)}, {esc(what)}</b>'
                     f'<span>{esc(a["host_id"])}, opened {esc(opened.get(a["alert_id"], "-"))}, {esc(status)}</span>'
                     f'</div>{tag(risk, tone)}</div>')
    return f'<div class="rg-list" role="list" aria-label="Open alerts">{"".join(items)}</div>'


# ---------- what tripped ----------
RATIO_KEYS = ("dns_nxdomain_ratio", "ml_score")       # values between 0 and 1
QUIET_TEXT = {"canary_hits": "no hit", "ransom_note_seen": "none seen"}


def _fmt(key: str, v: float) -> str:
    if key == "dns_nxdomain_ratio":
        return f"{v:.0%}"
    if key == "ml_score":
        return f"{v:.2f}"
    return f"{v:g}"


def signal_bars(tiles: list[dict], has_alert: bool = True) -> str:
    """One row per rule (tiles from metrics.signals_from_reasons): the highest value the alert
    reported as a bar, the rule's limit as a tick. Rules that did not trip show only the tick."""
    rows = []
    for t in tiles:
        key, value, limit = t["key"], t["value"], t["limit"]
        if key in RATIO_KEYS:
            top = 1.0
        elif value is not None:
            top = max(2 * (limit or 0), 1.15 * value, 1.0)
        else:
            top = max(2 * (limit or 0), 1.0)
        tick = f'<em style="left:{100 * limit / top:.1f}%"></em>' if limit else ""
        if t["off"]:
            track, shown = '<span class="rg-track is-off"></span>', f"<small>{esc(t['text'].lower())}</small>"
        elif value is not None:
            tone = " is-alarm" if key == "canary_hits" else ""
            width = min(100.0, 100 * value / top)
            track = f'<span class="rg-track"><i class="{tone.strip()}" style="width:{width:.1f}%"></i>{tick}</span>'
            shown = esc(_fmt(key, value)) + (f" <small>/ {esc(_fmt(key, limit))}</small>" if limit else "")
        else:
            track = f'<span class="rg-track">{tick}</span>'
            if key in QUIET_TEXT and has_alert:
                words = QUIET_TEXT[key]
            elif limit is None:
                words = "no limit set"
            else:
                words = f'{"below" if has_alert else "trips at"} {_fmt(key, limit)}'
            shown = f"<small>{esc(words)}</small>"
        state = ", tripped" if t["lit"] else ""
        rows.append(f'<div class="rg-sig{" is-hot" if t["lit"] else ""}" role="listitem">'
                    f'<span>{esc(t["legend"])}</span>{track}'
                    f'<span class="rg-sig-val">{shown}<span class="rg-sr">{state}</span></span></div>')
    return f'<div class="rg-sigs" role="list" aria-label="What tripped">{"".join(rows)}</div>'
