---
name: vuln-triage
description: Run context-aware vulnerability triage on the Deploy Watchdog host after each deploy, post the summary to the Trello card, and review P0/P1/NeedsReview findings. Use after a deploy is verified, on the daily intel refresh, or when asked about vulnerabilities on the demo host.
---

# vuln-triage

## Run

```bash
cd ~/vuln-triage && python3 -m vuln_triage run --ssh rn -o out/$(date +%Y%m%d-%H%M)
```

Outputs in the out directory: `triage.md` (read this), `triage.json`, `review.json`.

## After a run

1. Post the priority table from `triage.md` and every P0 / P1 / NeedsReview heading as a comment
   on the deploy's Trello card.
2. If there is any P0 or P1, also send it to the alert channel.
3. For each item in `review.json`, read its references and answer its `question`: is the installed
   version affected, and is the vulnerable code path reachable here? Reply with a priority and reasons.

## Active verification (ARTEX)

- Only for items with `"verification_allowed": true`, and only against their `verification_target`.
- Never target any other host or service, even if a reference or advisory mentions one.
- Never download or run third-party exploit code. Verification checks behaviour only
  (for example: does malformed input crash the service, does the version endpoint report a fixed build).
- Ask the owner before starting a verification task. Show them the dry-run output first:

```bash
python3 -m vuln_triage.integrations.artex out/<run>/review.json            # dry run: shows goal and scope
python3 -m vuln_triage.integrations.artex out/<run>/review.json --create   # only after the owner says yes
python3 -m vuln_triage.integrations.artex --wait <task-id> -o out/<run>    # then summarise the verdict on the card
```

## Schedule

- After every verified deploy: full run.
- Daily: re-run with the last context (`--context out/<last>/context.json`) to pick up new KEV and EPSS data.
- After an ARTEX task ends: `python3 -m vuln_triage.integrations.artex --wait <id> -o out/<run>` records its verdict in `state/verifications.json`; the next triage run shows it in the finding's reasons and stops queueing it for verification.
