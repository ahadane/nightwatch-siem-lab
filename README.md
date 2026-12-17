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

## Project credit

Codex helped implement the simulator. The portfolio author conducted the practice investigations, made the triage decisions, and wrote the reports. This is a training lab, not a production SIEM.
