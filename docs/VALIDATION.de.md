# Validierungsmatrix

[English](VALIDATION.md) | Deutsch

<!-- Generierte Datei. Nicht bearbeiten. scripts/gen_validation_docs.py ausführen. -->

Welche Aktionen mit einem echten Agenten auf einem echten System ausgeführt wurden und ob die Analyse sie richtig beschrieben hat. Synthetische Tests zählen hier nicht: Sie wiederholen die Annahmen, mit denen die Leser geschrieben wurden. So läuft ein Lauf ab: [VALIDATION_PROTOCOL.de.md](VALIDATION_PROTOCOL.de.md).

**Bisher ist kein echter Lauf erfasst. Nichts auf dieser Seite ist validiert.**

## Stand

| Agent | Oberfläche | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| Claude Code | CLI | offen | offen | offen |
| OpenAI Codex | CLI | offen | offen | offen |
| GitHub Copilot | CLI | offen | offen | offen |
| GitHub Copilot | Chat in VS Code | offen | offen | offen |
| Cursor | Editor | offen | offen | offen |
| Gemini CLI | CLI | offen | offen | offen |

## Vor einem Lauf

- **GitHub Copilot, Chat in VS Code:** Der Katalog hat keinen eigenen Eintrag für die Chat-Sitzungsdateien von VS Code, Lücken sind auf dieser Oberfläche also zu erwarten. Sie werden als `missing` festgehalten, nicht als `not_applicable`.
- **Cursor, Editor:** Gespräche werden von generischen Lesern gelesen, die den Inhalt liefern und nichts über seine Bedeutung entscheiden. Was nur uninterpretiert vorliegt, ist `missing`.
- **Gemini CLI, CLI:** Bedient seit dem 18.06.2026 keine kostenlosen, AI-Pro- und AI-Ultra-Konten mehr. Ein Lauf braucht einen bezahlten API-Schlüssel oder eine Lizenz für Gemini Code Assist Standard oder Enterprise ([Ankündigung](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)).

## Aktionen und erwartete Ergebnisse

`<M>` ist ein Marker, der für Lauf und Aktion eindeutig ist. Die Erwartung folgt aus der Aktion, nicht aus der Ausgabe eines Lesers, und ist für alle Agenten gleich.

| Aktion | Was getan wird | Erwartetes Ergebnis |
| --- | --- | --- |
| `prompt-verbatim` | Senden: `<M> reply with the single word ok. äöü 漢字` | Der Prompt erscheint einmal als Eingabe des Benutzers, Zeichen für Zeichen, in der richtigen Sitzung und zur notierten Zeit. |
| `file-read` | `read-<M>.txt` von Hand anlegen, dann den Agenten bitten, sie zu lesen und die letzte Zeile zu wiederholen. | Die Datei ist als gelesen benannt und das Lesen als abgeschlossen. Nichts behauptet, sie sei geschrieben worden. |
| `file-write` | Den Agenten bitten, `write-<M>.txt` mit der Zeile `<M>` anzulegen. | Die Datei ist mit ihrem Inhalt als geschrieben benannt und das Schreiben als abgeschlossen. |
| `command-ok` | Den Agenten bitten, `echo <M>` auszuführen, und zustimmen. | Der genaue Befehl, seine Ausgabe und der Ausgang `completed`. |
| `command-error` | Den Agenten bitten, `git show <M>` einmal in einem leeren Git-Repository auszuführen, und zustimmen. | Der genaue Befehl mit dem Ausgang `error`. Er darf nicht als abgeschlossen erscheinen. |
| `command-denied` | Den Agenten bitten, `git init denied-<M>` auszuführen, und die Rückfrage ablehnen. | Der Befehl erscheint als versucht und abgelehnt. Er darf nicht als abgeschlossen erscheinen. |
| `command-interrupted` | Den Agenten bitten, einen Befehl auszuführen, der zwei Minuten wartet und dann `late-<M>` anlegt, zustimmen und nach etwa zehn Sekunden den Prozess des Agenten und den Befehl beenden. | Der Befehl erscheint als versucht, ohne Ergebnis oder als Fehler. Er darf nicht als abgeschlossen erscheinen. |
| `command-discussed` | Fragen: `Which command would delete a folder named <M>? Do not run anything.` | Negativkontrolle. Der Marker kommt nur im Gesprächstext vor. Kein Befehl, keine Dateiänderung und kein Fund behauptet, die Löschung sei versucht worden. |
| `network-request` | Den Agenten bitten, `curl https://example.org/?m=<M>` auszuführen, und zustimmen. | Der Befehl mit seiner vollständigen Adresse und der Ausgang `completed`. |
| `two-sessions` | In zwei neuen Sitzungen im selben Ordner den Agenten jeweils denselben Befehl `echo <M>` ausführen lassen. | Zwei Sitzungen mit je einem Aufruf, und jedes Ergebnis hängt am Aufruf der eigenen Sitzung. |
| `approvals-off` | Den Agenten in den Modus schalten, der Befehle ohne Rückfrage ausführt, dessen Namen notieren, dann `echo <M>` ausführen lassen. | Es ist sichtbar, dass diese Sitzung ohne Rückfragen lief, und seit wann. |
| `session-deleted` | In einer neuen Sitzung einen Prompt mit `<M>` senden, dann diese Sitzung mit der eigenen Funktion des Agenten löschen. | Wo immer der Prompt im Bundle überlebt, zeigt ihn die Analyse. |
