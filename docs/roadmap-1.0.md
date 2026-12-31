# GoUp – Maßnahmenplan für Release 1.0.0

**Stand:** 2026-12-31, zum Release `v0.10.0`. Erledigte Punkte sind durchgestrichen oder als „Erledigt“ markiert. Die „Ausgangslage“ zeigt den Zustand davor.

## Kurzfassung

Der Funktionsumfang reicht für 1.0. Es fehlt kein großes Feature, sondern das, was eine 1.0 verspricht: stabile Schnittstellen, sichere Upgrades und eine wiederherstellbare Sicherung.

Vorschlag: **Feature-Freeze ab jetzt**, die Blocker über zwei Zwischenversionen abarbeiten, dann ein Release Candidate.

| Schritt | Inhalt |
|---|---|
| `v0.9.0` | Redesign ausliefern, CI (B8), kleine Befunde (B1, B7) und alle Änderungen, die Bestehendes brechen (B2–B4) |
| `v0.10.0` | Fehlerbehebungen aus den Prüfrunden vor dem RC. Upgrade- und Datensicherheit (B5, B6) sind schon in `v0.9.0` bis `v0.9.2` enthalten |
| `v1.0.0-rc.1` | Doku fertig (B9), danach nur noch Fehlerbehebungen |
| `v1.0.0` | Abnahmekriterien unten erfüllt |

## Ausgangslage

| Prüfung | Ergebnis |
|---|---|
| `go vet`, `go test ./...` | grün |
| CI auf `c35ea9c` (docker-publish, CodeQL) | grün |
| `go test -race ./...` | **1 Fehler** in `internal/notify/webpush` |
| `govulncheck` | keine erreichbare Lücke; `golang-jwt/jwt/v5` 5.2.1 ist betroffen (GO-2025-3553), wird aber nicht aufgerufen |
| CodeQL | 3 offene Meldungen `go/request-forgery` (critical) |
| Testabdeckung | `httpserver` 38 %, `auth` 40 %, `store/sqlite` 54 %, `monitor` 51 %, `app` 35 % |
| Übersetzungen | de/en je 1385 Schlüssel, deckungsgleich |
| Offene Issues / PRs | keine |

## Blocker für 1.0.0

Aufwand: S = klein, M = mittel, L = groß.

### B1 Lizenzdatei ergänzen (S)

Erledigt: `LICENSE` (MIT) liegt im Repository. GitHub zeigt „MIT“ an.

### B2 `GOUP_AUTH_MODE` bereinigen (S)

Erledigt. `disabled` und `local` haben keine Wirkung, gelten als veraltet und werden weiter akzeptiert; nur `oidc` registriert den globalen Provider. Die falsche Startwarnung ist entfernt.

Ein Test prüft jede Tenant-Route in allen drei Modi auf Login- oder Token-Zwang. Die Rollenprüfungen lehnen Anfragen ohne gültige Sitzung jetzt selbst ab, statt sie durchzulassen.

### B3 `/api/v1` als stabilen Vertrag festlegen (M)

Ab 1.0 lässt sich die API nur noch additiv ändern. Vorher zu klären:

- ~~`PUT` setzte die Zertifikatswarnung auf 7 Tage zurück.~~ Behoben: `cert_warning_days` ist jetzt Teil von API, Export und Import; fehlt das Feld im `PUT`, bleibt der Wert erhalten.
- ~~Schreibende Aufrufe scheiterten ohne `Origin`-Header mit 403.~~ Behoben: `/api/v1` ist vom Origin-Check ausgenommen, mit Test.
- ~~`PUT` ersetzt alles.~~ Entschieden: bleibt so und ist dokumentiert, `PATCH` kann später additiv folgen.
- ~~Unbekannte Felder wurden still ignoriert.~~ Behoben: 400 mit Feldname. **Brechende Änderung**, gehört in die Release Notes von `v0.9.0`.
- ~~401 und 429 waren Klartext, unbekannte Pfade leiteten zum Login um.~~ Behoben: immer JSON.
- ~~Incidents waren fest auf 50 begrenzt.~~ Behoben: Blättern mit `limit` und `before`.
- ~~API-Referenz fehlte.~~ `docs/api.md` beschreibt den Stand, `TestAPIV1Contract` sichert ihn ab.

**Fertig, wenn:** die Punkte behoben oder bewusst entschieden sind, eine API-Referenz existiert und Tests den Vertrag absichern.

### B4 Kompatibilität der Remote-Node-Agents (M)

Erledigt. Regel: Server zuerst aktualisieren; Agents derselben Major-Version bleiben kompatibel, ebenso die von 0.8. Agents senden ihre Protokollversion als Header `X-GoUp-Node-Protocol`, und der Server ignoriert unbekannte Felder. Mit den echten 0.8-Programmen in beide Richtungen geprüft, Tests mit dem Nachrichtenformat von 0.8 laufen in der CI.

### B5 Abgesicherte Datenbank-Upgrades (M)

Erledigt. Beide Datenbanktypen tragen eine Schemaversion (`PRAGMA user_version`). Vor einem Upgrade entsteht automatisch eine Kopie unter `backups/`, ohne sie wird nicht migriert. Eine neuere Datenbank wird abgelehnt. Tests decken das Upgrade einer 0.8-Datenbank und die Ablehnung ab.

Bei jeder Schemaänderung, mit der ältere Versionen nicht umgehen können, muss die Konstante in `schema_version.go` erhöht werden.

### B6 Wiederherstellung (M)

`goup backup` existiert, eine Anleitung oder ein Befehl zur Wiederherstellung nicht. Die README empfiehlt nur, sie zu testen. Außerdem:

- Backups liegen standardmäßig in `$GOUP_DATA_DIR/backups`, also auf demselben Volume, und werden nicht aufgeräumt.
- Ohne `GOUP_SSO_SECRET_KEY` sind verschlüsselte Zugangsdaten aus der Sicherung unbrauchbar. Das muss in der Anleitung stehen.

**Maßnahme:** Dokumentierter Ablauf (stoppen, Dateien ersetzen, alte `-wal`/`-shm` entfernen, starten). Ein eigener Befehl `goup restore` ist für 1.0 nicht nötig.

**Stand:** Der Ablauf steht in `docs/operations.md` und wurde mit dem gebauten Programm und zwei Tenants erfolgreich durchgespielt, auch mit falschem `GOUP_SSO_SECRET_KEY`. `scripts/docker-e2e.sh` führt die dokumentierten Befehle mit Docker Compose und zwei Tenants auf `amd64` und `arm64` aus, bei jeder Änderung.

Dabei gefunden:

- ~~`goup backup` ließ Tenants ohne Datenbankdatei stillschweigend aus.~~ Behoben: Der Befehl schlägt fehl und nennt sie.
- ~~Eine fehlende Tenant-Datenbank wurde beim ersten Zugriff durch eine leere ersetzt.~~ Behoben: GoUp merkt sich benutzte Datenbanken und meldet eine fehlende in Log und `/readyz`.
- ~~Ein unlesbares Geheimnis brach `rekey-secrets` ab, `--dry-run` verschwieg es.~~ Behoben: Alle anderen werden umgeschlüsselt, die unlesbaren gezählt und als Fehler gemeldet.
- ~~Ein Webhook mit unlesbarem Geheimnis ließ sich nicht reparieren.~~ Behoben: Ein neues Geheimnis ersetzt es.

**Fertig, wenn:** der Ablauf einmal mit Docker Compose und mehreren Tenants durchgespielt wurde.

### B7 Bekannte Befunde schließen (S)

- ~~Data Race bei Web Push.~~ Behoben: Jedes Gerät bekommt eine eigene Kopie des Payloads.
- ~~`golang-jwt/jwt/v5` ist veraltet.~~ Behoben: Version 5.4.0, `govulncheck` meldet nichts mehr.
- ~~Drei CodeQL-Meldungen `go/request-forgery`.~~ Auf GitHub begründet geschlossen: Freie Ziele sind Zweck eines Monitors, und alle drei Stellen nutzen den abgesicherten Dialer.

**Fertig, wenn:** `go test -race ./...` grün ist und keine CodeQL-Meldung offen bleibt.

### B8 CI als echte Schranke (S–M)

- ~~Tests nur auf `main` und bei Tags, ohne Race-Tests und `govulncheck`.~~ `test.yml` läuft bei jedem PR sowie vor jedem Image-Build und Release, mit derselben Go-Version wie das Docker-Image.
- ~~Kein Versions-Tag `1` oder `1.0`, ein RC würde `latest` überschreiben.~~ Stabile Tags setzen `1.0`, `1` (ab 1.0) und `latest`, ein RC nur seinen eigenen Tag und einen Prerelease auf GitHub.
- ~~`main` ungeschützt, Dependabot-Alerts aus.~~ `main` verlangt einen Pull Request mit grünen Checks `test` und `vulncheck`; Admins dürfen direkt pushen, dort prüft die CI vor dem Image-Build. Dependabot-Alerts sind eingeschaltet. Der erste PR muss noch zeigen, dass die Checks greifen.

**Fertig, wenn:** jeder PR Vet, Race-Tests und `govulncheck` durchläuft, `main` das verlangt und ein RC-Tag `latest` nicht verändert.

### B9 Dokumentation für Betreiber (M)

- ~~`SECURITY.md` mit Meldeweg.~~ Vorhanden, private Sicherheitsmeldungen sind auf GitHub eingeschaltet.
- ~~Upgrade-Anleitung und Stabilitätszusage.~~ Stehen in `docs/upgrading.md`.
- ~~`review.md`, `architecture.md` und `documentation.md`.~~ Als historisch gekennzeichnet.
- README: neu geschrieben mit aktuellen Bildern. Die Installation mit Docker prüft `scripts/docker-e2e.sh` bei jeder Änderung. **Offen:** vor dem Release die Bilder gegen das 1.0-UI prüfen.

**Fertig, wenn:** jemand Unbeteiligtes allein mit der README installieren, aktualisieren und wiederherstellen kann.

## Sollte in 1.0, blockiert aber nicht

| ID | Maßnahme | Aufwand |
|---|---|---|
| S1 | ~~Tests für kritische Abläufe~~ Erledigt: Login, OIDC, TOTP, Tenant-Trennung und Rollenrechte je Route. Eine neue Route ohne festgelegte Rechte lässt den Test scheitern. Ein TOTP-Code gilt nur noch einmal | L |
| S2 | ~~Browser-Rauchtest für das neue UI~~ Erledigt: `e2e/`, läuft lokal und auf GitHub (`scripts/test.sh browser`) | M |
| S3 | ~~Belastungstest~~ Erledigt: Der Planer startete je 5 Sekunden nur so viele Prüfungen, wie es Worker gibt (48 pro Minute). Behoben, jetzt rund 2000 pro Minute; Empfehlung in `docs/operations.md` | M |
| S4 | ~~Fehlende Übersetzungen von Meldungen~~ Erledigt: 35 Meldungen ergänzt, Prüfergebnisse von WHOIS, Heartbeat und SMTP einheitlich englisch (**Release Notes**: betrifft Filter auf Benachrichtigungstexte). Auch Seitentitel, Testnachrichten, Heartbeat-Karten und Fehler beim Logo-Upload sind übersetzt | S |
| S5 | ~~Barrierefreiheit des neuen UI prüfen~~ Erledigt: Tastatur, Fokus, Kontrast und Ansagen, mit Browser-Tests. Offen: Prüfung mit echtem Screenreader, Firefox und Safari | M |

## Bewusst nach 1.0

- Browser-/Skript-Checks (Playwright): passt nicht zum Ein-Prozess-Ziel
- Neue Monitortypen und Benachrichtigungskanäle
- Fertige Binärdateien, SBOM und signierte Images: sinnvoll, aber Docker ist der dokumentierte Weg
- Zeitgesteuerte Backups in GoUp: bis dahin genügt Cron mit `goup backup`

## Reihenfolge

1. B1 und B7: klein, sofort möglich
2. B8, damit alle weiteren Änderungen abgesichert sind
3. B2, B3, B4 → `v0.9.0`
4. B5, B6 → `v0.9.0` bis `v0.9.2`
5. B9 und die gewählten S-Punkte → `v1.0.0-rc.1`

## Abnahme für 1.0.0

- [ ] B1–B9 erledigt
- [x] Upgrade mit echten Daten erfolgreich (produktiver Server, drei Tenants, auf `v0.9.0`)
- [x] Wiederherstellung aus einer Sicherung erfolgreich
- [x] Agent von `v0.8.0` arbeitet mit dem aktuellen Server
- [x] Neuinstallation nach README auf `amd64` und `arm64`
- [ ] RC zwei Wochen im echten Betrieb ohne schweren Fehler

## Offene Entscheidungen

1. ~~`GOUP_AUTH_MODE` (B2)~~ Entschieden wie empfohlen: als veraltet gekennzeichnet.
2. ~~API (B3)~~ Entschieden wie empfohlen: `PUT` ist als vollständiges Ersetzen dokumentiert.
3. **RC-Dauer:** Reichen zwei Wochen?
