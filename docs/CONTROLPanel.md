# Node64 Control Panel 1.0.0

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

Serverseitig gerenderte Seiten lesen die Datenbank der Node. Deshalb wird der gesamte Webverkehr pro Sitzung und Environment auf einer eigenen Origin vermittelt. Die lokale Auswahl dient nur der Navigation. Kein API-Key ersetzt die Sitzung bei Formularen oder Schreibzugriffen. Die ursprüngliche Cluster-Funktion öffnet externe Seiten und bleibt davon unabhängig.


## Installation

Bei privaten Paketen zuerst mit Leseberechtigung anmelden (docker login ghcr.io). / Sign in with package read access first if the package is private.

1. compose.yaml und .env.example unter /docker/stack/node64-controlpanel ablegen. Compose lädt das fertige GHCR-Image. Eine eigene, vertrauenswürdige DNS-Zone für das Panel verwenden. panel.home.lab und *.panel.home.lab müssen auf denselben HTTPS-Eingang zeigen. Das Zertifikat braucht beide Namen. Keine anderen Anwendungen unter dieser Zone betreiben.
2. Datenverzeichnis für UID 65532 anlegen und einen **neuen** Schlüssel nur bei der Erstinstallation erzeugen. Das Skript überschreibt keinen vorhandenen Schlüssel. Zertifikatskette und privaten TLS-Schlüssel als fullchain.pem und tls.key im selben Secret-Verzeichnis bereitstellen. Alle drei Dateien müssen im Container für UID 65532 lesbar sein. Bei Compose mit Bind-Mounts die Hostrechte prüfen.
3. .env.example nach .env kopieren. PANEL_HOST ist der externe Host mit Port, ohne Schema, ohne :443 am Standardport. PANEL_BIND zunächst auf Loopback lassen. Beim Betrieb hinter einem Proxy Host, Origin und Upgrade erhalten, per HTTPS zum Container verbinden. Vor Freigabe den ersten Admin über /setup anlegen. Nur aus dem Verwaltungsnetz erreichbar machen.

```sh
cd /docker/stack/node64-controlpanel
install -d -o 65532 -g 65532 -m 0700 /docker/node64-controlpanel/data
secrets=/docker/node64-controlpanel/config/secrets
install -d -m 0700 "$secrets"
(umask 077; set -C; openssl rand 32 > "$secrets/master.key") &&
  chown 65532:65532 "$secrets/master.key"
cp -n .env.example .env
# .env und TLS-Dateien vorbereiten / prepare .env and TLS files
docker compose config -q
docker compose pull
docker compose up -d
docker compose ps
```

**English.** Place compose.yaml and .env.example under /docker/stack/node64-controlpanel. Use a dedicated DNS zone with the base and wildcard names pointing to the same TLS listener. Provide a trusted certificate covering both names. The commands above create a separate 32-byte binary master key on first install. Provide fullchain.pem and tls.key alongside it. Make all three secrets readable by UID 65532. Set PANEL_HOST to the visible authority including any nonstandard port. Keep loopback binding until the first administrator has completed /setup. Preserve Host, Origin and Upgrade through a TLS reverse proxy. Restrict access to your management network.

## Bedienung / Operation

- Einstellungen → Environments → Name und HTTPS-Ursprung eintragen. Optionale CA im PEM-Format. Der API-Key dient der Inventarisierung. Für E2 pro Benutzer auf der Ziel-Node unter Environment → Zugänge einen eigenen Schlüssel erzeugen und im Panel eintragen. Bei einem Test vor dem Speichern müssen neue Schlüssel erneut eingegeben werden. Benutzer ohne E2 melden sich regulär auf der vermittelten Seite an. E2 verlangt direkten TLS-Zugriff zum gebundenen Peer-Endpunkt. Ein TLS-terminierender Proxy vor der Ziel-Node kann das verhindern.
- Nur zentrale Administratoren können Environments verwalten und öffnen. Alle zentralen Administratoren sehen alle registrierten Ziele. Die Remote-Rolle gilt zusätzlich. Jeder Nutzer speichert seinen eigenen E2-Schlüssel. Der Inventarschlüssel ist gemeinsam. „Schlüssel entfernen“ entfernt diesen und den persönlichen E2-Schlüssel. Bei aktivierter E2-Sitzung schränkt Node64 insbesondere die Verwaltung von Zugangsdaten ein. Die reguläre Anmeldung bleibt für solche Aufgaben erforderlich.
- Beim Öffnen, Testen und Speichern wird der Status aktualisiert. Nach einem Ausfall erneut testen. Namen und Modulstände sind die letzte erfolgreiche Auskunft. Eine geänderte Adresse als neues Environment anlegen. Bearbeiten oder Deaktivieren entwertet alte Tab-Adressen. Entfernen löscht nur den lokalen Eintrag. Keine automatische Wiederholung von fehlgeschlagenen Schreibzugriffen. Bereits auf der Node angenommene Aktionen können nach Tabwechsel abschließen.
- Datenbank und Master-Key getrennt sichern. Verlust des Schlüssels betrifft auch TOTP und OIDC. Nur vertrauenswürdige Nodes registrieren. Die ausgeschaltete TLS-Prüfung lässt Manipulation von Anmeldungen und API-Schlüsseln zu. Netzwerkzugriff des Containers auf benötigte Ziele begrenzen. Alte Node-Sitzungen zusätzlich auf der Node widerrufen, wenn ein Zugang entzogen wird.

**English.** Add a trusted HTTPS origin under Settings → Environments. The shared API key discovers modules. A personal E2 key from the node's Environment access page enables native ticket login with the original confirmation, role and credential restrictions. Otherwise log in through the proxied node page. E2 requires direct TLS to the bound peer endpoint. Test before saving, then re-enter new secrets. Only central administrators can open and manage targets, and all administrators can see all targets. Clear removes the shared inventory key and your own E2 key. Status refreshes on open, test and save. Retest after outages. Create a new entry to change an address. Old tabs cannot be retargeted. Deletion affects local registration only. Requests already accepted on a node may still finish. Back up the database and master key separately, keep TLS checks enabled and restrict network egress.

## Grenzen / Limits

- Keine automatische Umschreibung von fremden OAuth-Rückrufen, WebAuthn-RP-IDs, absoluten Links in Nutzdaten oder Cluster-Links. Die Anmeldemethoden der Ziel-Node können feste externe Namen voraussetzen. Das Panel ist kein Proxy für DNS, UDP oder VPN. HTML wird für die Einfügung des Switchers bis 32 MiB gepuffert. Downloads mit Content-Disposition und Live-Daten werden separat durchgereicht.
- External callbacks, WebAuthn relying parties, absolute links embedded in content and cluster navigation may require the original origin. HTML insertion assumes the upstream frame and a maximum 32 MiB page. Downloads and live responses stream separately. The panel only proxies web management.
- Upstream merges should check cmd/node64/main.go, internal/web/server.go, view.go, settings_tabs.html, environment/remote.go and the frame marker in panel_proxy.go. Standard Dockerfile and regular node startup are retained. Pushes to main produce OCI artifacts. Release tags controlpanel-vX.Y.Z publish the version and latest to GHCR after verification.
