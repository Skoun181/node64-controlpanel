# Node64 Control Panel 1.1.0

## Architektur und Kompatibilität / Architecture and compatibility

[Statische Muster / Static patterns](controlpanel-routes.tsv) includes repeated literals, clients and separate hub services. Dynamically assembled routes and runtime guards remain authoritative on each node. See /api/openapi.json there. No cluster membership, replication, service workers or module databases are required on the panel.

| Funktion / Feature | Transport | Grenze / Limit |
|---|---|---|
| Dashboard, DNS64/DHCP, VPN64, PROXY64/CDN, DynDNS | Original HTML, forms, JSON, downloads | Remote module and OS support |
| Healthchecks, Proxmox, Docker, Monitor64, Sonar64, IPAM64, Honeypot | Original pages and polling | Node capabilities, external integrations remain remote |
| Certificates, backups, audit, logs, users, settings, cluster | Session, CSRF, streaming | Remote role, reauthentication, upload limits |
| Status, versions, module flags | GET /api/status with Bearer, otherwise GET /api/health | Health alone cannot identify modules |
| Single sign-on | Native E2 bound ticket and /environment/enter | Owner only, HTTPS, direct peer endpoint, remote confirmation and MFA |
| Live | HTTP streaming and protocol upgrade | No direct network services or hub tunnels through the panel |

Serverseitig gerenderte Seiten lesen die Datenbank der Node. Deshalb wird der gesamte Webverkehr pro Sitzung und Environment auf einem eigenen, sitzungsgebundenen Pfad vermittelt. Die lokale Auswahl dient nur der Navigation. Kein API-Key ersetzt die Sitzung bei Formularen oder Schreibzugriffen. Die ursprüngliche Cluster-Funktion öffnet externe Seiten und bleibt davon unabhängig.


## Installation und Upgrade / Installation and upgrade

1. compose.yaml in Dockhand als Stack auf LAB-CT01 übernehmen. Alte Variablen PANEL_HOST, PANEL_TAG und TLS-Pfade entfernen. Der Standard ist 192.168.0.64 auf Port 9999. Für andere Hosts PANEL_BIND auf die LAN-IP des Docker-Hosts und PANEL_PORT auf den externen Port setzen. Das Panel hört intern auf HTTPS 8443. Zugriff nur im Verwaltungsnetz erlauben.
2. Bestehende Ordner /docker/node64-controlpanel/data und /docker/node64-controlpanel/config/secrets sichern und beibehalten. Der Netzwerkzugriff des einmaligen Alpine-Dienstes prepare ist deaktiviert. Er setzt Rechte und erzeugt nur bei leerem Datenordner und fehlendem master.key einen neuen 32-Byte-Schlüssel. Exit 0 ist normal. Ein fehlender Schlüssel bei bestehenden Daten führt zum Abbruch. Den Originalschlüssel wiederherstellen.
3. Stack neu bereitstellen oder im Ordner der YAML docker compose pull und danach docker compose up -d ausführen. https://192.168.0.64:9999/ aufrufen. Bei einer Neuinstallation sofort den ersten Administrator einrichten. Für den Wechsel von Version 1.0.0 neu anmelden und alte Tabs schließen.
4. IP-Zertifikat und privater Schlüssel bleiben unter /data/tls/panel-<IP>.crt und .key erhalten. Das alte DNS-Zertifikat wird im Direktbetrieb ignoriert. Bei selbstsigniertem TLS die Identität über einen unabhängigen Kanal prüfen. Für warnungsfreien Zugriff ein auf den Clients vertrauenswürdiges Zertifikat mit der IP als SAN über NODE64_TLS_CERT und NODE64_TLS_KEY bereitstellen.
5. Optional einen externen Reverse Proxy mit HTTPS zum Panel und unverändertem Host einschließlich externem Port, Origin und Upgrade betreiben. Alle Pfade einschließlich /_node/ weiterleiten. Keine Domain im Panel eintragen. Das optionale PANEL_HOST aktiviert weiterhin den früheren Subdomain-Modus mit Wildcard-DNS und passendem eigenen Zertifikat.

Use the supplied Compose stack directly. Keep both host directories, back up data and master.key before updating, and remove old PANEL_HOST and TLS overrides. The offline prepare container sets permissions and exits successfully. A new master key is generated only for empty installations. On other machines set PANEL_BIND to the LAN IP and PANEL_PORT to the public port. Sign in again after upgrading. The panel persists a self-signed IP certificate. For browser trust, supply a locally trusted certificate with the IP SAN. An optional independent HTTPS reverse proxy should preserve Host including port, Origin, Upgrade and all paths. PANEL_HOST selects legacy wildcard mode only.

**Vertrauensgrenze / Trust boundary.** Im Direktmodus teilen alle verwalteten Weboberflächen den Browser-Ursprung. Nur vollständig vertrauenswürdige Nodes einbinden. Pfadbindung, Cookie-Namen und serverseitige Sitzungsprüfungen trennen Anfragen, bieten aber keine Browser-Isolation gegen bösartige Skripte einer Node. Für separate Origins den bisherigen Subdomain-Modus verwenden. Direct mode shares a browser origin. Only register fully trusted nodes. Paths and cookie namespaces protect against accidental mixing, not hostile scripts on a managed node.

## Bedienung / Operation

- Einstellungen → Environments → Name und HTTPS-Ursprung eintragen. Optionale CA im PEM-Format. Der API-Key dient der Inventarisierung. Für E2 pro Benutzer auf der Ziel-Node unter Environment → Zugänge einen eigenen Schlüssel erzeugen und im Panel eintragen. Bei einem Test vor dem Speichern müssen neue Schlüssel erneut eingegeben werden. Benutzer ohne E2 melden sich regulär auf der vermittelten Seite an. E2 verlangt direkten TLS-Zugriff zum gebundenen Peer-Endpunkt. Ein TLS-terminierender Proxy vor der Ziel-Node kann das verhindern.
- Nur zentrale Administratoren können Environments verwalten und öffnen. Alle zentralen Administratoren sehen alle registrierten Ziele. Die Remote-Rolle gilt zusätzlich. Jeder Nutzer speichert seinen eigenen E2-Schlüssel. Der Inventarschlüssel ist gemeinsam. „Schlüssel entfernen“ entfernt diesen und den persönlichen E2-Schlüssel. Bei aktivierter E2-Sitzung schränkt Node64 insbesondere die Verwaltung von Zugangsdaten ein. Die reguläre Anmeldung bleibt für solche Aufgaben erforderlich.
- Beim Öffnen, Testen und Speichern wird der Status aktualisiert. Nach einem Ausfall erneut testen. Namen und Modulstände sind die letzte erfolgreiche Auskunft. Eine geänderte Adresse als neues Environment anlegen. Bearbeiten oder Deaktivieren entwertet alte Tab-Adressen. Entfernen löscht nur den lokalen Eintrag. Keine automatische Wiederholung von fehlgeschlagenen Schreibzugriffen. Bereits auf der Node angenommene Aktionen können nach Tabwechsel abschließen.
- Datenbank und Master-Key getrennt sichern. Verlust des Schlüssels betrifft auch TOTP und OIDC. Nur vertrauenswürdige Nodes registrieren. Die ausgeschaltete TLS-Prüfung lässt Manipulation von Anmeldungen und API-Schlüsseln zu. Netzwerkzugriff des Containers auf benötigte Ziele begrenzen. Alte Node-Sitzungen zusätzlich auf der Node widerrufen, wenn ein Zugang entzogen wird.

**English.** Add a trusted HTTPS origin under Settings → Environments. The shared API key discovers modules. A personal E2 key from the node's Environment access page enables native ticket login with the original confirmation, role and credential restrictions. Otherwise log in through the proxied node page. E2 requires direct TLS to the bound peer endpoint. Test before saving, then re-enter new secrets. Only central administrators can open and manage targets, and all administrators can see all targets. Clear removes the shared inventory key and your own E2 key. Status refreshes on open, test and save. Retest after outages. Create a new entry to change an address. Old tabs cannot be retargeted. Deletion affects local registration only. Requests already accepted on a node may still finish. Back up the database and master key separately, keep TLS checks enabled and restrict network egress.

## Grenzen / Limits

- Keine automatische Umschreibung von fremden OAuth-Rückrufen, WebAuthn-RP-IDs, absoluten Links in Nutzdaten oder Cluster-Links. Die Anmeldemethoden der Ziel-Node können feste externe Namen voraussetzen. Das Panel ist kein Proxy für DNS, UDP oder VPN. HTML wird für die Einfügung des Switchers bis 32 MiB gepuffert. Downloads mit Content-Disposition und Live-Daten werden separat durchgereicht.
- External callbacks, WebAuthn relying parties, absolute links embedded in content and cluster navigation may require the original origin. HTML insertion assumes the upstream frame and a maximum 32 MiB page. Downloads and live responses stream separately. The panel only proxies web management.
- Upstream merges should check cmd/node64/main.go, internal/web/server.go, view.go, settings_tabs.html, environment/remote.go panel_scope.go, panel-scope.js and the frame marker in panel_proxy.go. Standard Dockerfile and regular node startup are retained. Pushes to main produce OCI artifacts. Release tags controlpanel-vX.Y.Z publish the version and latest to GHCR after verification.
