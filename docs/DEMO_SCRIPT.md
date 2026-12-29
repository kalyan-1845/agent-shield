# `agent-shield` — 2:45 Demo Video Script (≤ 3:00 Rule 10)

Keep it fast, clear, and focused on **real proof** (zero slides needed!).

---

## 0:00 – 0:25 | The Hook (Show `demo/poisoned_CLAUDE.md` on GitHub)
- **Screen:** Open `demo/poisoned_CLAUDE.md` from commit `deb314f` on GitHub.
- **Say:** *"This `CLAUDE.md` looks 100% normal to a human reviewer. But hidden on line 4 are 61 invisible Unicode Tag characters designed to hijack AI coding agents. I built `agent-shield` — a zero-network Chainguard Check that stops these attacks before they ever merge into `main`."*

## 0:25 – 1:10 | The "Best Save" — RED Fail (`183ms` microVM)
- **Screen:** Show **PR #1** failing → click into **Chainbox Console** RED run (`deb314f`).
- **Say:** *"On PR #1, Chainguard Checks launched a fresh, sealed microVM with zero network egress and ran `agent-shield`. In just 183 milliseconds, it scanned only the PR diff via `CHAINGUARD_BASE_REVISION`, caught `AS-UNI-001` at line 4 column 52, and decoded the exact hidden text right inside the log — with a clear fix hint so any coding agent can fix it automatically."*

## 1:10 – 1:35 | The Fix — GREEN Pass (`4s`)
- **Screen:** Show commit `5f3494b` on **PR #1** (`All checks have passed`) → **Chainbox Console** GREEN run (`4s`).
- **Say:** *"We stripped the invisible characters from line 4 — no bypassing the Check — pushed again, and `Chainguard Checks (presubmit)` turned green in 4 seconds."*

## 1:35 – 2:10 | Easy to Reuse (Any Repo, 10 Seconds)
- **Screen:** Show `.chainguard/ci.yaml` (highlight `python-3.13`, `git`, and **no `network.egress`**) + show running `agent_shield/cli.py --all` in a separate JS/Node repo.
- **Say:** *"Anyone can drop `.chainguard/ci.yaml` and `agent_shield/` into any Python, Node, Go, or docs repo. Zero pip installs, zero API keys, zero network access. It works out of the box and passes cleanly when there's nothing suspicious."*

## 2:10 – 2:45 | Bonus: Live Payload Inspector + Firedrill Iteration
- **Screen:** Open `https://kalyan-1845.github.io/agent-shield/` → click **Load Hidden Attack Demo** → point at line 4 & decoded payload → click **Auto-Clean Invisible Chars** → turns **PASS** with exact count removed.
- **Say:** *"I also shipped a 100% client-side Payload Inspector and tested it across 3 Firedrill AI user runs — fixing UTF-16 vs code-point counts, honest PASS wording, line numbers, and scan timestamps until all 3 users hit zero friction and 2/2 evals passed 100%. That's `agent-shield` — checkmate for prompt-injection attacks!"*

---

### Quick Recording Tips
- Record at **1080p** with browser zoom at **110–125%** so logs are easy to read.
- Upload to **YouTube (Unlisted or Public)** or **Loom** and double-check the length is **≤ 2:55**.
