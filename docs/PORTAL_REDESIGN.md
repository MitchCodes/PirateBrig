# Portal redesign

Software: operational administration interface, using the owner-approved adaptation of design-taste-frontend 2.5.1. Implemented locally on 2026-12-14. No deployment or push is part of this change.

## Design and scope

The whole portal shares a graphite and teal system, dark by default, with explicit light and system options. System fonts, restrained borders, semantic status colors, consistent spacing, and visible keyboard focus replace the earlier presentation. The appearance preference is the only new localStorage value (`piratebrig.theme`). No credentials, drafts, test results, or session data are persisted in browser storage.

Navigation groups Workspace, Oversight, Host administration, and Preferences without changing existing hash URLs. Mobile navigation has a backdrop, Escape handling, focus containment and return, and an inert background. The closed navigation is hidden from keyboard interaction. Broker state, pending approvals, appearance, emergency controls, and logout remain available.

| Area | Result |
| --- | --- |
| Overview | Broker readiness, quick actions, pending decisions, setup steps, and connections that are off or lack grants. No inference of live host health from enabled state. |
| Connections | Search by name/id/type; type and enabled-state filters; keyboard-accessible names; loading, empty, no-match, and error states. |
| Connector selection | Infrastructure, data/files, communication, and other categories. Every connector is still available, including unknown types through their existing JSON editor. Managed Linux hosts retain their separate inventory and access model. |
| SSH setup | Host → Authentication → Access → Review/save. Stage validation and a deliberate optional “Show all settings” view. Hidden stages retain in-memory state. Creation remains off; host setup, test, enable, and grants are separate actions. |
| SSH safety | Fetched host keys still need the administrator's comparison; helper/key constraints, shell capability warnings, typed confirmations, blocked paths, and risky-rule acknowledgements remain. |
| Connection detail | Shared header, settings, permissions, host setup where applicable, rule tester, and a connection-filtered view of the existing audit window. Tests show the broker reason first and distinguish absent checks from failures. Old results clear after settings save. |
| Permissions and approvals | Existing grant and approval semantics retained. Polling updates lists, not the exact request already open for review. No new approval default or automatic enabling. |
| Other pages | AI clients, client setup, approval channels, managed hosts, credentials/access, audit, schedules, settings, login/bootstrap, OAuth, and tamper screens use the shared responsive system. |
| Editing | Connection drafts/settings, broker settings, and channel edits warn before navigation or unloading. Connection/broker settings have discard actions. Session expiry unmounts protected page state immediately. |
| Accessibility | Keyboard tabs, dialog focus containment/return, skip link, field description/error associations, visible focus, reduced-motion handling, and mobile navigation containment. |

The backend remains the authority. No endpoints, authorization decisions, tokens, Host/Origin/CSRF checks, key-validation policy, or broker configuration were changed. VERSION moves from 0.8 to 0.9 for the new frontend features; no tag or release was created.

## Synthetic preview

From `src/PirateBrig.Portal/ui`, run `npm ci` and `npm run dev`, then open:

- `http://127.0.0.1:5175/?preview=default#/connections`
- `?preview=empty`, `?preview=error`, and `?preview=loading` on the connections route
- `?preview=login`, `?preview=bootstrap`, and `?preview=tamper` for gate screens

The preview is imported only behind Vite's development flag and an explicit query parameter. Its fetch replacement never delegates to the network; unsupported calls fail closed. Mutations are refused, apart from synthetic connection testing and local logout state. Use synthetic values only. The production build was checked for preview transport markers and does not contain them.

Run `node scripts/portal-visual-check.mjs` from the repository root with that dev server running. It uses an isolated Chrome/Edge profile, captures screenshots, and writes `.taste-skill/portal-audit/report.json`. Set `CHROME_PATH` if the browser is not in a standard location. Browser profiles and evidence are ignored by Git.

## Validation

- `npm run build`: passed (TypeScript and Vite production build). JavaScript 135.68 kB gzip; CSS 6.33 kB gzip. No new runtime dependency.
- `npm test`: 152 passed across 9 files. Covers existing connector forms, host-key confirmations, helper and shell access, grants, approvals, OAuth, credential clearing, and the added themes, dialog/tab keyboard behavior, field errors, draft retention/navigation, connection filters, neutral test checks, and retryable initial failure.
- Browser audit: 184 synthetic rendered states across 1440, 1024, 820, 768, 390, and 320 pixels; zero page-overflow or runtime-exception findings. Includes all main routes, SSH steps, connection tabs/test failure, auth/tamper/loading/error/empty screens, mobile navigation, and light overview. Screenshots were visually reviewed for desktop, tablet, mobile, light theme, and SSH failure/setup.
- Production bundle inspection: synthetic preview transport absent.
- No backend changes; .NET suites were not rerun. No real server, credential, approval, or production account was used for these checks.

The first browser script run selected the sidebar Settings button instead of the detail tab; the harness was corrected to prefer tabs. A subsequent navigation-context race was fixed in the harness. An existing Discord-cap test failed once during concurrent browser work and passed in isolation and in subsequent complete suites; the final complete suite passed. These failures are not recorded as passing runs.

## Taste skill adaptation

The owner chose an operational developer tool and explicitly waived full-screen heroes, decorative scenes, and mandatory marketing animation. The checker was run unchanged; it is designed for public marketing pages and its raw gate is **not a pass** for this application (latest run: 24 findings, round 2 of 3).

Applicable findings were fixed: connection-list heading order and mobile navigation visibility. The remaining marketing assumptions are documented, not hidden from the checker: screen-sized sections/heroes, a top marketing nav, one promotional action per screen, category-selling headlines, promotional imagery/moments, viewport-centered containers without an app sidebar, and non-router anchor checks, and a single heading per marketing section. The button-style finding counts the selected sidebar item as a third action style; it is a navigation state. The flush finding treats the page-header/filter boundary as a change of section ground, although both share the workspace background. This app intentionally uses a sidebar, compact forms/tables, repeated per-record controls, and hash routes. Content edges are equal within the main workspace, not across the entire viewport including navigation. Existing functional interface icons are retained.

No skill/checker files were edited. No headless detection, checker-specific rendering, or automatic approval of live actions was added. Application acceptance is based on the functional suite, production build, responsive browser audit, and visual inspection above; this is not a claim of full assistive-technology certification or production deployment verification.
