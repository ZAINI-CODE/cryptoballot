# Dashboard design notes

CryptoBallot is an educational prototype. Show what observers can check, display the evidence behind each outcome and keep simulation limits visible.

## Navigation

The Examiner sees ten pages. Administrator, Voter and Observer show six, three and five pages respectively. These are teaching views with no access control. The sidebar contains the role selector, page list, explain toggle, phase and demo controls. Local mode adds save controls. On a narrow screen use the sidebar toggle.

## Visual language

The dark background uses #0B0F1A and cards use #121829. Violet #7C5CFF marks primary actions, cyan #22D3EE marks information and green, amber and red accompany success, warning and failure text. Use Sora, Inter and JetBrains Mono where available, with system fallbacks. Keep long hashes readable on small screens.

## Interaction references

- [Overview](screenshots/01-overview.png) shows the phase and voter, token and ballot counts.
- [Cast a Vote](screenshots/02-receipt.png) separates the audit decision from the receipt.
- [Tally & Verify](screenshots/03-verification.png) shows counts, proof evidence and the verifier checklist.
- [Attack Lab](screenshots/04-editor.png) separates the three scenario groups from the copy editor.
- [Math Lab](screenshots/05-shamir.png) pairs the polynomial with selectable shares.
- The tour displays one explanation and its evidence at a time. The quiz keeps the reference answer hidden until requested.

## Review targets

Check at 390 and 1280 pixels. Test keyboard navigation and zoom separately before claiming accessibility compliance. The historic architecture diagram shows eight original pages. The tour and quiz now use views.py.
