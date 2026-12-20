# Control Panel 1.1.0 · Direktzugriff / Direct access

- Go integration tests exercise both direct paths and legacy wildcard hosts with five separate HTTPS test nodes. Separate tests check the IP SAN, persistent TLS certificate and remote cookie filtering.
- Browser checks used an isolated Edge profile with a loopback IP and separate ports. Login, two simultaneous node tabs, per-node status API, account navigation, native E2 confirmation and both dashboard layouts were exercised. Browser trust of a self-signed certificate was not tested.
- Der lokale Prozess wurde mit PANEL_IP=192.168.0.64 zweimal auf Loopback gestartet. Zertifikat und Testdaten blieben erhalten. Auf LAB-CT01 erfolgte kein Deployment.

# Control Panel 1.0.0 · Prüfbericht / Test report

Basis 752b6b4 (1.7.30), Vergleich 8f93210 (1.7.24). Linux unter WSL, Go 1.27.5, CGO_ENABLED=0. Keine produktiven Nodes. Die fünf Instanzen verwenden die originale Node64-Webschicht über HTTPS auf Loopback mit getrennten temporären SQLite-Datenbanken. Im Test sind die API-Handler direkt registriert, die produktiven Listener und Scheduler bleiben aus. Die Tests prüfen Konfigurationsänderungen, keinen Netzwerkbetrieb.

Five independent HTTPS web servers and SQLite databases, using the original handlers and migrations. Tests register handlers directly without the production module listeners or schedulers. They test management operations only.

| Prüfung / Check | Ergebnis / Result |
|---|---|
| go test ./... | PASS · 85 packages with tests, including existing render and authentication tests |
| go test ./internal/web -run TestPanelIsolation -v | PASS · five registrations, switching, API key discovery, private CA, untrusted certificate, rejected key, CSRF, E2 ticket, replay, session isolation and permissions |
| 1 + 2 | PASS · created DNS A record on node 1, verified absence on node 2 |
| 3 | PASS · updated VPN endpoint |
| 4 | PASS · created HTTP health check |
| 5 | PASS · changed DynDNS interval, created and edited proxy host |
| Ausfall und Entfernen / Outage and deletion | PASS · unavailable node returned 502, other node reachable, deleted registration refused, remote name retained |
| Mehrbenutzer / Multiple users | PASS · independent last selections, role downgrade denied access, cross-host cookie rejected |
| Laufende Anfrage / In-flight request | PASS · switched selection, cancelled old request, second node remained accessible |
| Browser | PASS · isolated Edge profile, two simultaneous tabs, E2 with native confirmation, dashboard on current source and 1.7.24 |
| Design | New and Classic, 1366 × 850 and 390 × 844. Desktop main content bounds matched, mobile page width matched after correction. No exhaustive pixel or theme suite. |
| Neustart / Restart | PASS · two starts of compiled binary using same temporary database and master key, healthcheck twice, saved connection retained, plaintext test key absent from HTML and stored row |
| gofmt, git diff --check, node --check internal/web/static/js/panel.js | PASS |
| Linux amd64 + arm64 | PASS · compiled both, executed amd64 only |
| Docker, Compose, Actions, registry | Not run. No local engine. No deployment or publication. |

Der Go-Integrationstest liegt in internal/web/panel_test.go. Browser-, Altversions- und Prozessprüfungen liefen separat im lokalen Testaufbau. Es gab keinen vollständigen End-to-End-Test aller Originalmodule, SSO-Anbieter, WebSockets, Streaming-Übertragungen, Uploads oder Wiederherstellungen.

The Go integration test is in internal/web/panel_test.go. Browser, older revision and process restart checks were separate local runs. Coverage does not establish full end-to-end equivalence for all original modules, identity providers, WebSockets, streams, uploads or restores.
