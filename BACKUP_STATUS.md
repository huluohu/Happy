# Private WIP source backup — paused 2026-11-02

**CURRENT BRANCH: incomplete multi-backend WIP, not runnable/qualified.** The main branch retains the separately qualified source snapshot.

This repository is a reviewed source snapshot, not a production release. Happy development is paused by the user. GitHub Actions is disabled for this source-only backup; no Pages, release, image publication or deployment is authorized.

## Branches

- `main`: curated source from locally qualified IPv6 checkpoint `cb14a614794185f093336766ddc7797628e1ce73`; runtime code `aafa1f2`. Existing local evidence:151frontend tests, fullrace core375.220s/server22.207s, actualIPv6/IPv4browser and cleanARM64Docker workflows. This backup operation did not rerun tests or certify other platforms. M02 and product remain partial.
- `wip/paused-2026-11-02`: current working source at local planning HEAD `5112ec0` plus preserved uncommitted multi-backend work. NOT integrated/independently reviewed/finally tested. Backend subset race63.576s/server4.811s passed, but frontend tests are RED and the planned UI/model write did not land. Do not treat this branch as runnable or accepted.

## Included and excluded

Include necessary source, synthetic tests and licensed project assets, lock files, Docker/Compose build context, workflows and project Markdown/design/CI documents. Known test credentials are synthetic placeholders/generated only in isolated test processes, with no real external account authority. Actual private keys/tokens/environment data/identity stores/session/browser state are excluded.

Exclude ALL docs/evidence raw logs/screenshots/receipts/scan attachments, ignored node_modules/dist/bin/data/.cache, original221commit history and unrelated worktrees. They remain local and were not pushed. M04 frozen stash `bb5792fc08dc5b0769ec9c822642439102c057a9` and its separate local backup remain untouched; NOT claimed uploaded or qualified. Original git history is intact, not rewritten.

## Known limits

M02 multi-target WIP is incomplete. Whole27modules0complete/9partial/18planned. NAS/router physical devices, remoteCI, production key custody/publicTLS/ACME and remaining platform/manual qualifications are open. Historical OS43High and JS664.02kB warning are not cleared. The separately authorized npm audit was0 vulnerabilities/197dependencies; not an OS-image scan.

Only snapshot history from the inspected source trees is uploaded, never --all/--mirror/force. No remote credentials are generated or expanded.
