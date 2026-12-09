# Sakura FRP 2.0 — Stage 4b screenshot evidence

- Source implementation commit: `7a327d3fedd4c1274d603c767524c1c03f253f56` on local branch `v2/sakura-frp` (based on stage 4a commit `d2ce245`). Evidence-only branch; no application code is included here.
- Synthetic data only: `visual-tcp`, `visual-udp`, loopback targets `127.0.0.1`, isolated FRPS/FRPC 0.71.0, local Keycloak test identities. No production addresses, accounts, credentials, tokens, or user data.
- Desktop viewport 1440 px; mobile viewport 390 px. Both light and dark themes. All nine PNGs reviewed visually; PNG metadata empty. The stale snapshot state was simulated in the browser and is labeled as such; it is not evidence of a live exporter failure.
- Browser walkthrough: TCP create/edit traffic verified, UDP create/edit/delete with unique post-delete datagram unanswered, two-tab SSE, missing-CSRF and viewer mutation rejected with HTTP 403, responsive width checks passed, FRPC offline state shown. Real isolated Go FRPS/FRPC lifecycle separately verified create/edit/delete for TCP and UDP and rollback on injected FRPC startup failure.
- Tests: Go race suite 53 pass, 3 opt-in skips, 0 failures; real FRP lifecycle 1 pass; local Keycloak E2E 1 pass; `go vet ./...`, `go build ./...`, `npm run check` (0 errors/warnings), `npm run build` (Vite 7.3.8, 108 modules), and `git diff --check` all exited 0.

| Image | Scenario | Size | Theme | Bytes | SHA-256 |
|---|---|---:|---|---:|---|
| `01-desktop-light-initial.png` | Initial empty inventory | 1440×1000 | Light | 145173 | `2406d3ff5373ddf505751d26d3b703eef872ede062811707f3687a0ea21efa66` |
| `02-desktop-light-tcp-form.png` | Inline TCP create form | 1440×1073 | Light | 153935 | `992195ea716fb57099a303f00849835d66b3dd8acf5a731f0194ed5a40acdde4` |
| `03-desktop-light-second-tab-tcp-created.png` | TCP created; second tab updated by SSE | 1440×1000 | Light | 155048 | `8071df11d818a9f7d6cdec761eab8c3871a282b4bdf4c5dd00d004d3c6b80842` |
| `04-desktop-dark-tcp-udp-created.png` | TCP and UDP tunnel inventory | 1440×1075 | Dark | 169987 | `48477d6dfefa1d70ee28ed6ff1af4507d68204cccfcd7890e0593815c3159c8a` |
| `05-mobile-dark-udp-edited.png` | Mobile UDP edit completed | 390×1724 | Dark | 139283 | `6bf4c734cf63896b1e55a1555163e1800b56867b614f9d1c4b9c9fdd06b6fd43` |
| `06-mobile-dark-udp-deleted.png` | Mobile UDP removed | 390×1615 | Dark | 129677 | `38b5eed26d545e0f18e4bf150b86a3d3b873ebea97bc7c1b6f03d035f56fc05d` |
| `07-mobile-dark-all-deleted.png` | Empty state after both deletes | 390×1624 | Dark | 127526 | `c8a3c32378f1cabcd9975ce71e6982f5561cbf724deff7f8cca4f4f6c4793408` |
| `08-desktop-dark-frpc-offline.png` | Local FRPC adapter unavailable | 1440×1000 | Dark | 147422 | `714eee6354d6ac2ad59ed9ba7f28dd6f9a902058b98e4f40ff3ee7ae0ddb45d6` |
| `09-desktop-light-stale-snapshot-simulated.png` | Browser-simulated stale snapshot indicator | 1440×1000 | Light | 146993 | `216231b07870a5f5904967bee90177ebafb36dcae24340aff4aab24ec52ba3fd` |

Total image payload: 1,315,044 bytes. This branch contains only the nine reviewed PNGs and this manifest; no Sakura source, configuration, logs, or credentials.
