# Sakura FRP 2.0 — Stage 4a screenshot evidence

- Source implementation commit: `9094bf68e9e229c68d1cf0b5ba99cdaca037ddba` (includes the dark-theme contrast correction; based on `f33e5f9b497c4a10ca05fa86f869052c3c88e10a`).
- Test data only: synthetic Keycloak realm/user `Sakura Test`; FRP proxy `visual-test`; loopback backends `127.0.0.1:18081` and `127.0.0.1:18082`; local FRPS public test port `20099`. No production addresses, accounts, credentials or service data appear.
- Browser: locally installed Chromium, desktop viewport 1440 px and mobile viewport 390 px.
- Review: all nine images inspected visually; PNG metadata empty; no credentials, tokens, infrastructure addresses or personal data found. SHA-256 values below make each image verifiable.
- UI walkthrough: authenticated synthetic admin, empty inventory, create (pending then observed), edit (pending then observed), delete (one confirmation then observed absent). Public loopback FRP returned backend A then B; after deletion the connection was refused. Browser walkthrough exited 0.
- Test results: Go race suite 7/7 packages, 46 pass, 3 opt-in skips, 0 failures; Keycloak 26.8.2 E2E 1 pass; FRPS/FRPC 0.71.0 TCP+UDP lifecycle/rollback 1 pass; `go vet ./...` and `go build ./...` exit 0; `npm run check` 0 errors/0 warnings; Vite 7.3.8 build passed (108 modules).

| File | Scenario | Viewport | Theme | Bytes | SHA-256 |
|---|---|---:|---|---:|---|
| `01-login-test-idp.png` | Synthetic Keycloak sign-in | 1440×1000 | IdP default | 329352 | `8220fb86cb7e95dbb4b41a2639c1e97795c96a169175e2f9db823489aebc0685` |
| `02-desktop-light-empty.png` | Empty live FRPC inventory | 1440×1000 | Light | 145150 | `5a4119fa817c80be1be41e1a04bc255539dc5482ff44f0a43023e6920437e6e2` |
| `03-desktop-light-create-form.png` | Inline TCP create form with synthetic values | 1440×1073 | Light | 153986 | `68448a599a2bfea865ea11630b1dfe56cc80679a8de4d8ba7c741eaa680688c2` |
| `04-mobile-light-operation-progress-create.png` | Pending create and progress | 390×1283 | Light | 99600 | `3e9c3197c1b8e59df583e01fc851c9f1df676d2617454e6e5d7e0de3eafa3bd3` |
| `05-desktop-light-created.png` | Created tunnel observed running | 1440×1000 | Light | 154578 | `9f1ec2b069475f2b1270750a06b1e4d1c4d04a6f9bcec00a086588830bde841e` |
| `06-desktop-dark-edit-form.png` | Inline edit form | 1440×1055 | Dark | 171877 | `93debc0096546993f98ed278ff13f9b28f91e96924b58e84b0e12839bbe54498` |
| `07-mobile-dark-operation-progress-edit.png` | Pending edit and progress | 390×1316 | Dark | 110173 | `8817417a4b02a7613b57be015e803d26fdca879b8a866254b1c9d2bfb1eb22dc` |
| `08-desktop-dark-edited.png` | Edited tunnel observed on backend B | 1440×1000 | Dark | 165829 | `f6cb9888a4efc55fb2317d3879f7a0f05150072dfa36c441523978591440833c` |
| `09-mobile-dark-after-delete.png` | Deleted tunnel absent; completed operation history | 390×1403 | Dark | 115597 | `7eb03f23a500da0235e51d1b5921e8ebfce541a64a50950988528bec5c483930` |

Total image payload: 1,446,142 bytes. This branch contains only these nine PNG images and this manifest; no application source, configuration, logs or credentials.
