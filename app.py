"""Nightwatch | A local sign-in review exercise."""
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

DATA = Path(__file__).with_name("signins.csv")


def read_events():
    with DATA.open(encoding="utf-8-sig", newline="") as file:
        rows = []
        for timestamp, account, result, device in list(csv.reader(file))[1:]:
            if result not in ("failed", "success") or not account.strip():
                raise ValueError("Invalid event")
            time = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
            rows.append((time, account, result, device))
        return rows


def detect(events):
    recent = defaultdict(deque)
    alerts = []
    for time, account, result, *_ in sorted(events, key=lambda row: row[0]):
        if result != "failed":
            continue
        window = recent[account]
        while window and time - window[0] > timedelta(minutes=5):
            window.popleft()
        window.append(time)
        # Report the threshold crossing once while the count stays high.
        if len(window) == 5:
            alerts.append((account, window[0], time))
    return alerts



import json
import secrets
from urllib.parse import parse_qs
from http.server import ThreadingHTTPServer

PORT = 8766
ORIGIN = f"http://127.0.0.1:{PORT}"
TOKEN = secrets.token_hex(24)
SAVE = DATA.with_name("cases.json")
import threading
LOCK = threading.Lock()
GRADES = ("Escalate", "Benign", "Need more evidence")
BRIEF = {
    "demo-ivy": ("Escalate", "The owner denied the new browser session. Preserve the rule and sign-in records, request session revocation and forwarding removal, and check delivery logs for actual exposure. A rule alone cannot prove delivery."),
    "demo-pine": ("Benign", "Network records confirmed the managed device used the London VPN exit. Verify the exact IP and session before dismissing a geographic jump."),
    "demo-reed": ("Need more evidence", "A saved password on the phone was stale. The regular retries and separate laptop session suggested this. Confirm the device with the owner before closing as benign."),
}


def shift():
    with DATA.with_name("training.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = []
        for stamp, user, kind, device, ip, city, dest, approval in list(csv.reader(f))[1:]:
            if kind not in ("success", "failed", "forward") or not user.strip():
                raise ValueError
            rows.append((datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S"), user, kind,
                         device, ip, city, dest, approval))
        return sorted(rows, key=lambda r: r[0])


def signals(rows):
    hits = defaultdict(list)
    pending, last = {}, {}
    bursts = {(user, end) for user, start, end in detect(rows)}
    for t, user, kind, device, ip, city, dest, approval in sorted(rows, key=lambda r: r[0]):
        def flag(level, title):
            hits[user].append((level, f"{t:%H:%M:%S} | {title}"))
        if kind == "failed" and (user, t) in bursts:
            pending[user] = t
            flag(1, "Five failures in five minutes")
        if kind == "success":
            if user in pending and t - pending.pop(user) <= timedelta(minutes=10):
                flag(2, "Success within ten minutes of a burst")
            if user in last:
                prev, place = last[user]
                if city != place and t - prev <= timedelta(minutes=30):
                    flag(2, f"Possible impossible travel from {place} to {city}")
            last[user] = t, city
        if kind == "forward" and approval != "approved" and not dest.lower().endswith("@lab.example"):
            flag(3, "Unapproved external forwarding")
    return hits


def table(rows):
    body = ""
    for t, user, kind, device, ip, city, dest, approval in rows:
        detail = f"{dest} ({approval})" if dest else "-"
        body += (f"<tr><td>{t}</td><td>{escape(user)}</td>"
                 f'<td><span class="{escape(kind)}">{escape(kind)}</span></td>'
                 + "".join(f"<td>{escape(v)}</td>" for v in (device, ip, city, detail)) + "</tr>")
    return """<section><table><thead><tr><th>UTC</th><th>Account</th><th>Event</th>
    <th>Device</th><th>Source IP</th><th>Location</th><th>Forwarding target</th>
    </tr></thead><tbody>""" + body + "</tbody></table></section>"


def page(events, failed_only):
    rows = [(*r, "-", "-", "", "") for r in events if not failed_only or r[2] == "failed"]
    return ("<h1>First shift</h1><p>Five failures per account in any five minutes, including both endpoints. "
            "Check for a stale password or repeated guessing.</p>" +
            "".join(f"<article>{escape(u)} | {start} to {end} UTC</article>" for u,start,end in detect(events)) +
            '<nav><a href="/intro">All sign-ins</a><a href="/intro/failed">Failed only</a></nav>' + table(rows))


def records():
    with LOCK:
        return json.loads(SAVE.read_text(encoding="utf8")) if SAVE.exists() else {}


def dashboard(path, rows, cases):
    hits = signals(rows)
    roster = sorted(hits, key=lambda u: max(hits[u])[0], reverse=True)
    if path.startswith("/case/"):
        user = path[6:]
        if user not in hits or user not in BRIEF:
            raise KeyError
        note, verdict = cases.get(user, ["", ""])
        output = f'<a href="/">&#8592; Queue</a><h1>{escape(user)}</h1>'
        output += "<article>" + "".join(f"<p>{escape(label)}</p>" for _, label in hits[user]) + "</article>"
        output += table([r for r in rows if r[1] == user])
        options = "".join(f"<option>{v}</option>" for v in GRADES)
        output += f"""<article><h2>Investigation notes</h2>
        <form method="post"><input type="hidden" name="token" value="{TOKEN}">
        <label>What happened, what could explain it, and what would you verify next?
        <textarea maxlength="3000" name="note" placeholder="Use fictional details only">{escape(note)}</textarea></label>"""
        if verdict:
            recommended, explanation = BRIEF[user]
            output += f"""<p>Closed &middot; Your decision: <b>{escape(verdict)}</b></p>
            <h2>Debrief &middot; {recommended}</h2><p>{explanation}</p>
            <button name="action" value="save">Reopen with these notes</button>"""
        else:
            output += f"""<button name="action" value="save">Save notes</button>
            <select name="decision" aria-label="Decision"><option value="">Choose a decision</option>{options}</select>
            <button name="action" value="close">Close &amp; reveal debrief</button>
            <p>Closing requires notes and a decision. Actions affect this exercise only.</p>"""
        return output + "</form></article>"
    if path not in ("/", "/failed", "/mail"):
        raise KeyError
    closed = sum(bool(cases.get(u, ["",""])[1]) for u in roster)
    result = f"""<h1>Investigation queue</h1>
    <p>Review each account, record your reasoning and close the case to unlock its debrief.</p>
    <div class="stats"><b>{len(roster)-closed} open cases</b><b>{closed} closed</b>
    <b>{sum(map(len,hits.values()))} alerts</b><b>{len(rows)} events</b></div><div class="grid">"""
    for u in roster:
        rank = max(hits[u])[0]
        state = "Closed" if cases.get(u, ["",""])[1] else "Open"
        result += f"""<a class="card" href="/case/{escape(u)}"><span class="s{rank}">{['','Medium','High','Critical'][rank]}</span> &nbsp; {state}
        <h2>{escape(u)}</h2>{len(hits[u])} alert(s) &middot; Review case &#8594;</a>"""
    result += """</div><details><summary>Rule guide &amp; network context</summary>
    <p>Medium: five failures in a rolling five minutes. High: the first success within ten minutes after a burst, or consecutive successes in different lab cities within 30 minutes. These cities are far apart. VPNs can change apparent location. The London VPN exit is 198.51.100.6.</p>
    <p>Critical: forwarding outside lab.example without approval. Check delivery records before concluding that mail left the account. Severity sets review priority. It cannot establish compromise.</p></details>
    <nav><h2>Raw events</h2><div>"""
    for url, label in [("/", "All"), ("/failed","Failed only"), ("/mail","Mail rules")]:
        active = 'aria-current="page"' if path == url else ""
        result += f'<a href="{url}" {active}>{label}</a>'
    return result + "</div></nav>" + table([r for r in rows if path == "/" or r[2] == {"/failed":"failed","/mail":"forward"}[path]])

STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#f1f5f8;color:#162e40;font:16px/1.5 "Segoe UI",sans-serif}
main,header{max-width:1250px;margin:auto;padding:20px 4%}
header,nav,.stats{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px}
header,header a{color:#a6f4db;letter-spacing:1px;font-size:14px}
aside,.stats{background:#112c3d;color:white}
.stats{padding:16px 24px;border-radius:12px}
h1{font-size:clamp(28px,5vw,38px);letter-spacing:-1px;margin:8px 0}
h2{font-size:21px;margin:6px 0}
p{margin:6px 0 16px}
section,article,.card,details{background:white;border:1px solid #d8e2e7;border-radius:12px;overflow:auto}
article,details,.card{padding:18px 22px}
article,details,nav,.grid{margin:18px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(235px,1fr));gap:16px}
.card:hover,.card:focus{border-color:#116762;box-shadow:0 4px 10px #112c3d15}
a,button,select{display:inline-block;text-decoration:none;color:#155e60;font:600 15px "Segoe UI",sans-serif;padding:10px 13px;border-radius:7px;cursor:pointer}
button,select{border:1px solid #116762;margin:5px 6px 5px 0}
a[aria-current],button{background:#116762;color:white}
summary{cursor:pointer;font-weight:600}
textarea{display:block;width:100%;min-height:110px;padding:12px;margin:12px 0;border-radius:6px;font:inherit}
table{width:100%;border-collapse:collapse;text-align:left;white-space:nowrap;font-variant-numeric:tabular-nums;font-size:14px}
td,th{padding:10px 13px;border-bottom:1px solid #e5ecef}
th{font-size:13px;background:#e7eef2;color:#405968}
span{font-size:14px;font-weight:600;padding:2px 9px;border-radius:6px;background:#dff5eb;color:#12644e}
.failed,.s2{background:#ffe8df;color:#993812}
.s1{background:#fff2c6;color:#805600}.s3{background:#a71f42;color:white}
.forward{color:#5845a4;background:#eeeaff}
"""


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def do_GET(self):
        if self.headers.get("Host") != ORIGIN[7:]:
            return self.send_error(403)
        try:
            if self.path in ("/intro", "/intro/failed"):
                content = page(read_events(), self.path.endswith("failed"))
            else:
                content = dashboard(self.path, shift(), records())
        except KeyError:
            return self.send_error(404)
        except (OSError, ValueError, csv.Error, TypeError, AttributeError, IndexError):
            return self.send_error(500, "Check the lab CSV and case files")
        body = f"""<!doctype html><html lang="en"><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Nightwatch | Analyst lab</title><style>{STYLE}</style>
        <aside><header><b>NIGHTWATCH / TIER 1</b><div><a href="/">Training shift</a>
        <a href="/intro">First shift</a></div>FICTIONAL DATA</header></aside>
        <main>{content}</main></html>""".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        user = self.path[6:]
        if (self.headers.get("Host") != ORIGIN[7:] or self.headers.get("Origin") != ORIGIN
                or not self.path.startswith("/case/") or user not in BRIEF
                or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 40000:
                return self.send_error(413)
            form = parse_qs(self.rfile.read(size).decode(), max_num_fields=5)
            if form.get("token") != [TOKEN]:
                return self.send_error(403)
            action = form["action"][0]
            note = form.get("note", [""])[0].strip()
            decision = form.get("decision", [""])[0] if action == "close" else ""
            if action not in ("close", "save") or len(note) > 3000:
                raise ValueError
            if action == "close" and (not note or decision not in GRADES):
                return self.send_error(400, "Go back and add notes and a decision")
            with LOCK:
                data = json.loads(SAVE.read_text(encoding="utf8")) if SAVE.exists() else {}
                data[user] = [note, decision]
                temp = SAVE.with_suffix(".tmp")
                temp.write_text(json.dumps(data, indent=2), encoding="utf8")
                temp.replace(SAVE)
        except (ValueError, KeyError, TypeError):
            return self.send_error(400)
        except OSError:
            return self.send_error(500, "Unable to save notes")
        self.send_response(303)
        self.send_header("Location", self.path)
        self.end_headers()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", PORT), Handler) as server:
        print(f"Open {ORIGIN}/  |  Ctrl+C to stop", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
