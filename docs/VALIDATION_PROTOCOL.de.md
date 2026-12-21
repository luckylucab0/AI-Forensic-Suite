# Validierungsprotokoll

[English](VALIDATION_PROTOCOL.md) | Deutsch

So wird eine Zeile der [Validierungsmatrix](VALIDATION.de.md) verdient. Ein Lauf ist eine
Agentenversion auf einem Betriebssystem. Die Aktionen und ihre erwarteten Ergebnisse stehen
in `validation/plan.yaml` und wurden vor jedem Lauf festgeschrieben.

## Regeln

- **Der Agent ist echt, das Gerät ist ein Testgerät.** Ein frisches Benutzerprofil ohne
  private oder geschäftliche Daten und ein Testkonto verwenden.
- **Die Wahrheit kommt nicht aus der Suite.** Was geschehen ist, wird am Gerät festgestellt:
  Existiert die Datei, welchen Hash hat sie, was stand im Terminal. Die Aussage des Agenten,
  er habe etwas getan, ist keine Bestätigung.
- **Eine Abweichung ist ein Ergebnis.** Weicht die Analyse von der Erwartung ab, wird das so
  festgehalten. Die Erwartung wird nicht angepasst, der Leser in einer eigenen Änderung.
- **Was nicht ausgeführt wurde, bleibt offen.** Die Aktion in der Laufdatei weglassen.

## Ablauf

1. Version des Betriebssystems, Agentenversion laut Agent und Commit dieses Repositorys
   notieren. Einen leeren Arbeitsordner mit `git init` anlegen.
2. Pro Aktion einen Marker wählen, zum Beispiel `AFXVAL-0115-command-ok`, und ihn überall
   einsetzen, wo der Plan `<M>` sagt. Bei Befehlen genau diesen Befehl verlangen.
3. Die Aktionen aus [der Matrix](VALIDATION.de.md#aktionen-und-erwartete-ergebnisse)
   ausführen. UTC-Zeit, eigenes Vorgehen und den Zustand des Geräts aufschreiben, bevor
   irgendeine Analyse läuft.
4. Den Agenten schließen und auf demselben Gerät sammeln:

   ```bash
   python3 collector/collect.py --out ./run-bundle
   ```

   Unter Windows: `powershell -ExecutionPolicy Bypass -File collector\collect.ps1 -Out .\run-bundle`.
5. Auswerten:

   ```bash
   uv run afx verify ./run-bundle
   uv run afx ingest ./run-bundle --case run.db
   uv run afx scan --case run.db
   uv run afx export --case run.db --out run-export
   ```

   Den Export nach jedem Marker durchsuchen. `afx-tools.csv` hat eine Zeile pro
   Werkzeugaufruf mit dessen `outcome`, `afx-events.jsonl` jedes Ereignis mit vollem Text,
   `afx-findings.csv` die Funde der Regeln.
6. `validation/run-template.yaml` nach `validation/runs/<datum>-<ziel>-<os>.yaml` kopieren,
   ausfüllen und `uv run python scripts/gen_validation_docs.py` ausführen. Eine
   unvollständige Datei wird abgewiesen.

## Ergebnisse

| Ergebnis | Bedeutung |
| --- | --- |
| `match` | Die Analyse sagt, was die Erwartung sagt. |
| `wrong` | Die Analyse behauptet etwas, das nicht oder anders geschehen ist. |
| `missing` | Der Beleg ist im Bundle oder auf dem Gerät, und die Analyse zeigt ihn nicht oder nur uninterpretiert. |
| `not_recorded` | Der Agent hat auf dem Gerät keine Spur davon hinterlassen. |
| `not_applicable` | Der Agent hat keine solche Funktion. Unter `observed` festhalten. |

Vor `not_recorded` die Dateien des Bundles und die Datenordner des Agenten nach dem Marker
durchsuchen. Eine einfache Textsuche sieht nicht in komprimierte Dateien und manche
Datenbanken hinein, deshalb unter `observed` festhalten, was durchsucht wurde. Im Zweifel
`missing` wählen.

## Was veröffentlicht wird

Nur die Laufdatei. Das Bundle bleibt bei der Person, die den Lauf gemacht hat, und
`manifest_sha256` bindet das Ergebnis daran. Laufdateien sind öffentlich: keine Benutzer-,
Geräte- oder Organisationsnamen und keine Inhalte von außerhalb des Tests.
