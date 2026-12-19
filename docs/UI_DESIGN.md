# CryptoBallot UI Design Notes

Interactive design canvas (4 key screens: Overview, Cast-or-audit, Tally & Verify, Attack Lab): https://claude.ai/artifact/G7kr4wHr7eUQD2vjzcUrEn

## Principles
1. One screen per phase of the election, in the order a real election runs.
2. Show the cryptography, not just the result: explain mode, commitments, proofs and checklists.
3. Every defence is visible as a green DEFENDED or ✅ line with evidence.
4. Roles reduce clutter: Voter sees 3 pages, Observer 5, Administrator 6, Examiner all 8.

## Tokens (implemented in the CSS block of `app.py`)
| Token | Value | Use |
|---|---|---|
| Background | #0B0F1A | page |
| Surface | #121829 | cards, border #1F2942 |
| Text / muted | #E6EAF5 / #98A3C4 | body / secondary |
| Accent | #7C5CFF (text variant #A895FF) | primary buttons, active nav |
| Cyan | #22D3EE | links, info |
| Green / Amber / Red | #34D399 / #FBBF24 / #F87171 | success / warning / failure |
| Headings | Sora 600-800 | titles, KPI numbers |
| Body | Inter 400-600 | text |
| Mono | JetBrains Mono | hashes, keys, evidence |
| Radius | 14 px cards, 10 px buttons | |

## Layout
Left sidebar (224 px): brand, role selector, navigation, phase pill, explain toggle, state password. Main column max 1100 px: page title, lifecycle stepper, KPI row, content cards. Below 760 px the sidebar becomes a horizontal strip and rows stack.

## Page wireframes
* **Overview:** stepper, 5 KPI cards, 6-step protocol strip, board activity and refusal log.
* **Cast a Vote:** step 1 token (blind signature values), step 2 choose and prepare, commitment hash, Audit or Cast, receipt banner with Merkle proof.
* **Tally & Verify:** result bars, trustee status with threshold, verified banner, check list.
* **Attack Lab:** scoreboard, three tabs, attack cards with story, defence, status and evidence.

## Accessibility
Text contrast at least 4.5:1, real buttons and labels, touch targets 44 px, colour never the only signal (icons and words accompany green and red).
