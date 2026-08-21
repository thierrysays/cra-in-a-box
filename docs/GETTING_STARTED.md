# Getting started

**From a machine with nothing installed to a defensible reporting position, in
about twenty minutes.**

This guide assumes nothing. If you have never opened a terminal, never installed
Python and have never used git, you are the reader it was written for. Every
command is given in full.

No hardware, no network, no account. The advisory feed is a local file — the
scanner never calls out.

If you already work in Python: `pip install -e ".[dev]" && make demo && make
scan` and skip to [What the demonstration proves](#what-the-demonstration-proves).

---

## Table of contents

- [Part 0 — What you are about to run, and why](#part-0--what-you-are-about-to-run-and-why)
- [Part 1 — Open a terminal](#part-1--open-a-terminal)
- [Part 2 — Install Python](#part-2--install-python)
- [Part 3 — Get the code](#part-3--get-the-code)
- [Part 4 — Make a virtual environment](#part-4--make-a-virtual-environment)
- [Part 5 — Install the project](#part-5--install-the-project)
- [Part 6 — Run the tests](#part-6--run-the-tests)
- [Part 7 — Run the whole chain](#part-7--run-the-whole-chain)
- [What the demonstration proves](#what-the-demonstration-proves)
- [Part 8 — The clock, on your own dates](#part-8--the-clock-on-your-own-dates)
- [Part 9 — Try to make a deadline disappear](#part-9--try-to-make-a-deadline-disappear)
- [Part 10 — Read the artefacts](#part-10--read-the-artefacts)
- [Part 11 — Exit codes, and why they matter in CI](#part-11--exit-codes-and-why-they-matter-in-ci)
- [Troubleshooting](#troubleshooting)

---

## Part 0 — What you are about to run, and why

The Cyber Resilience Act asks a manufacturer a hard question with a clock
attached: *of everything your scanner just found, which items carry a legal
deadline — and who decided about the rest?*

**11 September 2026** is when the Article 14 reporting obligations begin to
apply. From that date, an actively exploited vulnerability in a product you
placed on the market starts a **24-hour** clock.

This repository runs the whole chain end to end: components in, a defensible
list out. Its product is a **reduction** — from many raw matches down to the few
that carry a deadline, with every dismissal owned by a named author.

Going from many findings to few is easy. Doing it so that each removal has an
owner and a written reason is the work, and it is what this demonstrates.

**Every CVE, product and manufacturer in the demonstration is fictional.** They
are not real identifiers and must not be replaced with real ones.

**Time:** about twenty minutes. **Cost:** nothing. **Risk:** none.

---

## Part 1 — Open a terminal

A terminal is a window where you type commands instead of clicking.

**Windows** — Windows key, type `powershell`, Enter.
**macOS** — ⌘ + Space, type `terminal`, Enter.
**Linux** — Ctrl + Alt + T.

Type a command, press Enter, wait for the prompt. Lines starting with `#` are
comments — do not type them.

---

## Part 2 — Install Python

You need Python **3.10 or newer**.

```bash
python3 --version        # Windows: python --version
```

If that shows 3.10 or higher, skip to Part 3. Otherwise:

**Windows** — [python.org/downloads](https://www.python.org/downloads/), run the
installer, and **tick "Add python.exe to PATH"** on the first screen. It is easy
to miss and everything afterwards fails without it. Then close and reopen your
terminal.

**macOS** — [python.org/downloads](https://www.python.org/downloads/), or
`brew install python@3.12`.

**Linux (Debian/Ubuntu)** —
```bash
sudo apt update && sudo apt install python3 python3-pip python3-venv git
```

---

## Part 3 — Get the code

```bash
git clone https://github.com/thierrysays/cra-in-a-box
cd cra-in-a-box
```

No git? Open the repository in a browser, click the green **Code** button,
**Download ZIP**, unzip it, then type `cd ` (with a space) in the terminal and
drag the folder onto the window.

```bash
ls          # Windows PowerShell: dir
```

You should see `README.md`, `pyproject.toml`, `src`, `tests`, `examples`.

---

## Part 4 — Make a virtual environment

A private box for this project's dependencies, so it cannot disturb anything
else. It is one folder, `.venv`; deleting it undoes this section.

```bash
python3 -m venv .venv
```

Activate it:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Your prompt should now start with `(.venv)`.

> **Windows: "running scripts is disabled on this system"** — run this once,
> then activate again:
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
> ```

**Activate in every new terminal window.** A "command not found" later is almost
always this.

---

## Part 5 — Install the project

```bash
pip install -e ".[dev]"
```

One runtime dependency: `cryptography`, which signs update manifests. That is
deliberate and it is the repository's own subject matter — under the CRA every
dependency is a component you must list in an SBOM, monitor against advisories,
and remediate for at least five years. Taking a dependency to save a hundred
lines, in a repository about the cost of dependencies, would be an argument
against its own thesis.

```bash
crab --version
```

---

## Part 6 — Run the tests

```bash
python -m pytest
```

A row of dots, then `... passed`, in about a third of a second.

Three real defects were found by these tests during construction, all invisible
to code review: component identity that included the version (which made every
SBOM diff unreadable), `2.0` comparing unequal to `2.0.0`, and a leap-day crash
in the five-year support check. They are written up in
[the build log](BUILD_LOG.en.md).

---

## Part 7 — Run the whole chain

```bash
crab demo --out ./run
```

```
  SBOM       9 components, 88.9% matchable
  scan       6 raw match(es) → 3 actionable → 1 with an Article 14 deadline
             ⚠ 1 exploited vulnerability — the 24-hour early-warning clock starts
               at the moment you became aware
  VEX audit  1 stale 'under_investigation' statement(s)

  Article 14 case CASE-2026-004 — aware at 2026-09-15T07:20:00.000Z
    early_warning  due 2026-09-16T07:20:00.000Z  filed
    notification   due 2026-09-18T07:20:00.000Z  filed
    final_report   due 2026-10-03T06:40:00.000Z  filed

  update 2.3.1 accepted: True
  rollback to 2.2.1    : False ← rollback refused: security_version 6 is below the
                                device's 8

  Annex VII pack: 4 gap(s), retain until 2036-03-01
```

---

## What the demonstration proves

**`6 raw → 3 actionable → 1 with a deadline`** is the whole argument, and the
three numbers are three different things.

- **raw** — an advisory range covers a component version. Arithmetic. Nobody may
  shrink it.
- **actionable** — does it apply to *our* build? A named author may shrink this,
  with a justification from a closed list.
- **reportable** — does it start a legal clock? This moves **only** for
  `not_affected` or `fixed`.

That separation is the point. A single "triage" step that collapses all three
lets a dismissal quietly delete a deadline. Here it cannot: parking a finding in
`under_investigation` reduces nobody's obligation, and the test
`test_vex_reduces_the_work_queue_without_touching_the_deadline` exists to keep it
that way. It is the most important test in the repository.

**`88.9% matchable`** is the number people skip. Components without a Package URL
are never matched — silently name-matching them would invent findings. They are
reported instead, so you know the size of your blind spot rather than mistaking
it for a clean result.

**`1 stale 'under_investigation'`** — that is the status people park things in
and forget. It gets audited.

**`Annex VII pack: 4 gap(s)`** — the technical file prints what is *missing*
first, and reports `complete` only when every element has evidence. A document
that looks finished is worse than one that admits what it lacks.

**`rollback refused`** — a signed update may not move a device to a lower
`security_version`. Equal is fine; lower raises a distinct error type, because
rolling a fleet back onto a known-vulnerable build is a different event from
declining an update.

---

## Part 8 — The clock, on your own dates

This is the one-shot utility, and the part you will actually reuse.

```bash
crab deadlines --aware-at 2026-08-20T07:20:00Z
```

```
Article 14 clock — aware at 2026-08-20T07:20:00.000Z
  recipients: ENISA, coordinating CSIRT, single reporting entry point

  early warning  (24h)  2026-08-21T07:20:00.000Z   OVERDUE 6.6h
  notification   (72h)  2026-08-23T07:20:00.000Z   due in 41.4h

  final report  (14d)  clock not started — it runs from the date a corrective or
                       mitigating measure becomes available
```

Put in the moment you became aware, in UTC, and read off your deadlines. Try a
severe incident instead:

```bash
crab deadlines --aware-at 2026-08-20T07:20:00Z --trigger severe_incident
```

The final-report clock differs: **fourteen days** from a corrective measure
becoming available for a vulnerability, **one calendar month** from the 72-hour
notification for an incident. A calendar month, not thirty days — a notification
filed on 31 January is due on 28 February, not 2 March.

An awareness timestamp in the future is **refused**, not clamped.

---

## Part 9 — Try to make a deadline disappear

The interesting adversary here is not an outside attacker. It is a team at hour
six of a disclosure who would prefer the tool to be flexible.

Every one of these is refused. They are pinned in `tests/test_adversarial.py` —
run `python -m pytest tests/test_adversarial.py -v` to watch them.

| What someone would try | What happens |
|---|---|
| Backdate awareness after filing, to make a late report look on time | Refused. Awareness is immutable once **anything** is filed — the deadlines in the filed documents were computed from it |
| Record awareness with no name against it | Refused. `""`, `"unknown"` and `"n/a"` are not attributions; a 24-hour clock starts at an organisational fact |
| File the 72-hour notification without the early warning | Refused. The stages are cumulative |
| Overwrite an inconvenient filing | Refused. Corrections go in the *next* stage, leaving the original standing |
| File late and have it quietly accepted | Accepted **and stamped**. `late_by_minutes` is recorded, never zeroed |
| Dismiss a finding and lose its deadline with it | The work queue shrinks; the deadline does not |
| Ship a downgrade to a vulnerable version | Refused |

That fifth row is worth pausing on. Refusing a late filing would produce no
filing at all, which is worse in every direction. Silently accepting it would
destroy the only record that the breach happened. So it is accepted, and the
breach is on the record. → [ADR 0006](adr/0006-late-filings-are-accepted-and-stamped.md)

---

## Part 10 — Read the artefacts

```bash
ls ./run
```

Thirteen artefacts and two firmware payloads. The ones to open:

| File | What it is |
|---|---|
| `annex-vii-pack.md` | The technical file. **Start at the gap list** |
| `case-CASE-2026-004.json` | The filings, their deadlines, and any `late_by_minutes` |
| `scan-triaged.json` | The three reductions, with the reasoning |
| `vex.openvex.json` | Every dismissal, with its author and justification |
| `sbom-diff.json` | What changed between 2.3.0 and 2.3.1 |

Open `sbom-diff.json`. An upgraded component appears as **changed** — not as one
removed plus one added. That sounds like a detail until hour two of an incident,
when this file is the thing you are reading to work out what moved. Getting it
wrong was one of the three defects the tests caught.

---

## Part 11 — Exit codes, and why they matter in CI

```bash
crab scan --sbom ./run/sbom-2.3.0.cdx.json --feed ./run/advisories.json
echo $?          # Windows PowerShell: $LASTEXITCODE
```

You will see `1`. That is correct, and it is the design:

| Code | Means |
|---|---|
| `0` | Ran, found nothing to act on |
| `1` | **Ran, and found something you must act on** |
| `2` | Did not run — a broken invocation (missing file, bad JSON, a directory) |

Both `crab scan` and `crab sbom coverage` exit `1` on a finding, so they can gate
a build. **Do not "fix" that.**

`1` and `2` must never be collapsed together. Someone who cannot tell "the scan
found nothing" from "the scan never ran" has no information at all, and on
11 September 2026 those two have opposite consequences.

---

## Troubleshooting

**`command not found: python3`** — Windows uses `python`. If it still fails,
Python is not on your PATH; reinstall and tick the box.

**`command not found: crab`** — the virtual environment is not active. Your
prompt should start with `(.venv)`. Re-run the activate command from Part 4.

**`No module named cra_in_a_box`** — environment not active, or Part 5 did not
finish. Re-run `pip install -e ".[dev]"`.

**`crab scan` exits 1 and I think it failed** — it did not. Exit 1 means it found
something reportable. See Part 11.

**`awareness timestamp is in the future`** — correct behaviour. `--aware-at`
must be a moment that has already happened.

**`make: command not found`** — `make` is optional; use `crab demo --out ./run`
directly.

**Starting over** — delete `.venv` and repeat from Part 4.

---

## Where to go next

| You are | Read |
|---|---|
| A compliance or product-security reader | [Functional specification](FUNCTIONAL_SPEC.md), then [Control map](CONTROL_MAP.md) |
| An engineer | [Architecture](ARCHITECTURE.md), then [Technical reference](TECHNICAL_REFERENCE.md) |
| A security reviewer | [Threat model](THREAT_MODEL.md), then `tests/test_adversarial.py` |
| Wondering what it cannot do | [Threat model](THREAT_MODEL.md) — R-2 first, the feed has no freshness check |
| Here for the AI Act instead | The sibling [`edge-ai-refusal-runtime`](https://github.com/thierrysays/edge-ai-refusal-runtime) |
