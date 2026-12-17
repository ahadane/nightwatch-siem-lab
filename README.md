# Nightwatch SIEM Lab

A local Python lab for practicing Tier 1 SOC investigations across two simulated shifts. All events, accounts, cases, and network addresses in the datasets are fictional. The simulator does not use live systems or take response actions.

## Run locally

With Python 3.10+ installed, open a terminal in this folder. There are no third-party dependencies.

| Task | Command | Open |
| --- | --- | --- |
| Shift 1 | `python app.py` | http://127.0.0.1:8766/ |
| Shift 2 | `python shift2.py` | http://127.0.0.1:8767/ |
| Tests | `python -B -m unittest -v` | |

On Windows, use `py -3` instead of `python` if that is how your Python installation is available. The browser pages run on this computer only. Press Ctrl+C in the terminal to stop a shift.

## Investigation workflow

1. Pick a ticket and trace activity by account, device, or IP.
2. Cite the event IDs that support your decision, then state what the evidence does not prove.
3. Decide whether to close as benign, escalate, or gather more evidence. Submit to compare your reasoning with the training debrief.

The lab creates local `cases.json` and `reports2.json` files for progress and notes. Those files are excluded from Git. Use fictional information only.

## Case study: Ticket 201, suspicious sign-ins

**What I checked.** I started with an authentication-failure alert and filtered the fictional log by the listed source IP, `203.0.113.49`. The same `Web-X` browser session label appeared on failed sign-ins for eight distinct accounts. At **17:04:22 UTC**, event **E076** showed a successful sign-in for `demo-hazel` from that same source and browser label. It was the only success in that group of attempts.

**Why I escalated.** The reference desk distinguished browser sessions from managed workstations labeled `WS-*`. I compared the alert with normal activity: Hazel’s earlier managed sign-in came from `WS-17`. A browser session alone wasn't enough to call this an incident, but the failures across multiple accounts followed by one success from the same source made suspected password spraying and possible account compromise worth escalating. The events don't establish which passwords were tried, who signed in, or whether any files were accessed.

**What I recommended.** I marked the ticket critical in the lab. In a real incident, I'd recommend temporarily restricting the affected account and revoking its active sessions under the response playbook. I'd then review activity after E076 for file access or account changes and check the other targeted accounts for follow-on activity. No real accounts or sessions were affected.

## Project credit

Codex helped implement the simulator. The portfolio author conducted the practice investigations, made the triage decisions, and wrote the reports. This is a training lab, not a production SIEM.
