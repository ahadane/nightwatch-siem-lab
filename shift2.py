"""Second shift. Fixed exercise tickets, searchable fictional evidence."""
import csv
import json
import threading
from html import escape as e
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlencode
from http.server import ThreadingHTTPServer
from app import Handler, STYLE, TOKEN, GRADES

ROOT = Path(__file__).parent
SAVE = ROOT / "reports2.json"
ORIGIN = "http://127.0.0.1:8767"
LOCK = threading.Lock()
FIELDS = ["Summary and affected accounts", "Evidence and timeline (UTC) - cite event IDs",
          "Potential impact and alternative explanations", "Recommended actions and next checks"]
TICKETS = {
 "201": ("17:00", "Authentication failures", "203.0.113.49", "Escalate",
 "Eight accounts failed from Web-X in under four minutes. E076 shows a success for demo-hazel. Suspect password spraying, although the logs cannot establish which passwords were used. Review all targeted accounts and request containment of the new session."),
 "202": ("18:00", "Authentication prompts", "demo-oak", "Escalate",
 "Five denied pushes preceded approval and a new session. The owner reported unexpected prompts. Suspect MFA fatigue. Verify with the owner through a trusted channel and request session revocation and MFA review."),
 "203": ("19:00", "Authentication failures", "192.0.2.90", "Benign",
 "The shared gateway matches the maintenance record. Each failure has a corresponding managed success within a minute. Confirm the change scope and document the affected users."),
 "204": ("21:01", "Transfer volume", "demo-sage", "Benign",
 "The user, device, archive, time and volume match the approved export. Record the change ID. A different destination or dataset would require follow-up."),
 "205": ("22:12", "Transfer volume", "demo-jade", "Escalate",
 "Two sensitive downloads totaling 2370 MB preceded a blocked USB write. Investigate possible insider misuse or a compromised account. Preserve endpoint and access logs. The block shows zero bytes via this attempt. Intent and data loss remain unconfirmed."),
 "206": ("23:32", "Late session", "demo-flax", "Need more evidence",
 "The new browser and out-of-hours access need verification. The small download alone is inconclusive. Check the on-call roster, MFA records and device ownership. The earlier failed login for this account used another IP. A link is possible but unproven.")
}


def events():
    with (ROOT / "shift2.csv").open(encoding="utf-8-sig", newline="") as file:
        return [(f"E{i:03}", *row) for i,row in enumerate(list(csv.reader(file))[1:],1)]


def load():
    return json.loads(SAVE.read_text(encoding="utf8")) if SAVE.exists() else {}


def link(ticket, query="", kind=""):
    return "/?" + e(urlencode(dict(case=ticket,q=query,kind=kind))) + "#log"


def render(ticket, q, kind, reports):
    rows = events()
    done = sum(bool(reports.get(k,{}).get("decision")) for k in TICKETS)
    out = f"""<aside><header><b>NIGHTWATCH / SHIFT 02</b> FICTIONAL DATA &middot; UTC
    <a href="http://127.0.0.1:8766/">Previous shift</a></header></aside>
    <main><h1>Evening handoff</h1><p>April 10 &middot; {len(rows)} events &middot; {done} of 6 reports closed</p>
    <p>Choose a ticket. Trace related events across accounts, assign priority and file your report.
    Save drafts before switching views.</p><div class="grid">"""
    for key,(time,title,seed,*_) in TICKETS.items():
        record = reports.get(key,{})
        status = "Closed" if record.get("decision") else "Draft" if record else "Open"
        out += f'<a class="card {"chosen" if key==ticket else ""}" href="/?case={key}"><span>{status}</span> &nbsp; #{key} / {time}<h2>{title}</h2>{seed}</a>'
    out += """</div><details><summary>Reference desk &middot; hours, network and approved changes</summary>
    <p>Normal access runs 07:00-19:00 UTC. No overnight roster was supplied. WS devices are managed. Web labels identify browser sessions. A shared IP alone cannot identify a person.</p>
    <p>CHG-41 / 19:00-19:10 / Gateway 192.0.2.90 / identity migration. One retry per managed account expected for lake, maple, oak, pearl and rose.</p>
    <p>CHG-58 / 21:00-21:30 / demo-sage / WS-25 / Project archive export up to 3000 MB. No other bulk exports listed.</p></details>"""
    if ticket:
        seed = TICKETS[ticket][2]
        out += f'<nav><h2>Ticket #{ticket} &middot; {seed}</h2><a href="{link(ticket,seed)}">Trace {seed}</a><a href="#report">Jump to report</a></nav>'
    kinds = "".join(f'<option {"selected" if k==kind else ""}>{e(k)}</option>' for k in sorted({r[3] for r in rows}))
    matches = [r for r in rows if (not kind or r[3]==kind) and q.lower() in " ".join(r).lower()]
    out += f"""<form id="log"><input type="hidden" name="case" value="{ticket}">
    <input name="q" aria-label="Search evidence" placeholder="Account, IP, ID or text" value="{e(q)}">
    <select name="kind" aria-label="Event"><option value="">All events</option>{kinds}</select>
    <button>Search</button><a href="{link(ticket)}">Clear filters</a> {len(matches)} results
    </form><p>Select any account, IP or device to follow it across all event types.</p>
    <section><table><thead><tr><th>ID</th><th>UTC</th><th>Account</th><th>Event</th><th>Source IP</th><th>Device</th><th>Details</th></tr></thead><tbody>"""
    for row in matches:
        out += "<tr>" + "".join(f'<td><a href="{link(ticket,v)}">{e(v)}</a></td>' if i in (2,4,5) else f"<td>{e(v)}</td>" for i,v in enumerate(row)) + "</tr>"
    out += "</tbody></table></section>"
    if not ticket:
        return out + "</main>"
    record = reports.get(ticket,{})
    decision = record.get("decision","")
    out += f"""<article id="report"><h2>Incident report / #{ticket}</h2>
    <form method="post" action="/{ticket}"><input type="hidden" name="token" value="{TOKEN}">"""
    if decision:
        expected, explanation = TICKETS[ticket][-2:]
        out += f'<p>{e(record["priority"])} priority &middot; {e(decision)}</p>'
        for i,label in enumerate(FIELDS):
            out += f'<b>{label}</b><p class="note">{e(record[str(i)])}</p>'
        return out + f'<h2>Debrief / {expected}</h2><p>{explanation}</p><button name="action" value="save">Reopen report</button></form></article></main>'
    def select(name, choices):
        return f'<select required name="{name}" aria-label="{name}"><option value="">Choose {name}</option>' + "".join(f'<option {"selected" if record.get(name,record.get("draft_choice","") if name=="decision" else "")==v else ""}>{v}</option>' for v in choices) + "</select>"
    out += select("priority",["Low","Medium","High","Critical"])
    for i,label in enumerate(FIELDS):
        out += f'<label>{label}<textarea required maxlength="3000" name="{i}">{e(record.get(str(i),""))}</textarea></label>'
    return out + select("decision",GRADES) + '<button formnovalidate name="action" value="save">Save draft</button><button name="action" value="close">Close and reveal debrief</button></form></article></main>'


class Desk(Handler):
    def do_GET(self):
        url = urlsplit(self.path)
        if self.headers.get("Host") != ORIGIN[7:] or url.path != "/":
            return self.send_error(404)
        params = parse_qs(url.query)
        ticket = params.get("case",[""])[0]
        if ticket and ticket not in TICKETS:
            return self.send_error(404)
        try:
            html = render(ticket,params.get("q",[""])[0],params.get("kind",[""])[0],load())
        except (OSError,ValueError,IndexError,TypeError,AttributeError,csv.Error):
            return self.send_error(500,"Check Shift 2 files")
        css = """section{max-height:420px}th{position:sticky;top:0}td a{padding:0;font-size:14px}
        .grid{grid-template-columns:repeat(auto-fit,minmax(min(310px,100%),1fr))}
        input{padding:11px;border-radius:6px;border:1px solid #789;max-width:100%}
        .chosen{outline:3px solid #117367}.note{white-space:pre-wrap;overflow-wrap:anywhere}
        label{display:block;margin-top:12px}textarea{min-height:80px}"""
        body = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Nightwatch | Shift 2</title><style>'+STYLE+css+'</style>'+html+'</html>').encode()
        self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        key = self.path[1:]
        if (key not in TICKETS or self.headers.get("Origin") != ORIGIN or
            self.headers.get("Host") != ORIGIN[7:] or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
            return self.send_error(403)
        try:
            n = int(self.headers.get("Content-Length","0"))
            if not 0 < n <= 150000:
                return self.send_error(413)
            form = {k:v[0].strip() for k,v in parse_qs(self.rfile.read(n).decode(),max_num_fields=9).items()}
            if form.get("token") != TOKEN:
                return self.send_error(403)
            with LOCK:
                data = load()
                record = {str(i):form.get(str(i),"") for i in range(4)}
                priority = form.get("priority","")
                if any(len(v)>3000 for v in record.values()) or priority not in ("","Low","Medium","High","Critical"):
                    raise ValueError
                record["priority"] = priority
                if form.get("action") == "close":
                    if not all(record.values()) or form.get("decision") not in GRADES:
                        raise ValueError
                    record["decision"] = form["decision"]
                elif form.get("action") == "save":
                    if form.get("decision") in GRADES:
                        record["draft_choice"] = form["decision"]
                    if data.get(key,{}).get("decision"):
                        record = data[key]
                        record["draft_choice"] = record.pop("decision")
                else:
                    raise ValueError
                data[key] = record
                temp = SAVE.with_suffix(".tmp")
                temp.write_text(json.dumps(data,indent=2),encoding="utf8")
                temp.replace(SAVE)
        except (ValueError,TypeError,AttributeError):
            return self.send_error(400,"Check report fields")
        except OSError:
            return self.send_error(500,"Could not save report")
        self.send_response(303)
        self.send_header("Location",f"/?case={key}#report")
        self.end_headers()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1",8767),Desk) as server:
        print(f"Open {ORIGIN}/ | Ctrl+C to stop",flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
