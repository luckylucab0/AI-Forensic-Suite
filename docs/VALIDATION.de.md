# Validierungsmatrix

[English](VALIDATION.md) | Deutsch

<!-- Generierte Datei. Nicht bearbeiten. scripts/gen_validation_docs.py ausführen. -->

Welche Aktionen mit einem echten Agenten auf einem echten System ausgeführt wurden und ob die Analyse sie richtig beschrieben hat. Synthetische Tests zählen hier nicht: Sie wiederholen die Annahmen, mit denen die Leser geschrieben wurden. So läuft ein Lauf ab: [VALIDATION_PROTOCOL.de.md](VALIDATION_PROTOCOL.de.md).

1 Lauf/Läufe erfasst. Ein Ergebnis gilt nur für diese Agentenversion auf diesem System.

## Stand

| Agent | Oberfläche | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| Claude Code | CLI | 2.1.354: 12 von 13 ausgeführt (9 `match`, 1 `wrong`, 1 `missing`, 1 `not_recorded`) | offen | offen |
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
| `no-false-findings` | Nur die Aktionen oben ausführen, die Regeln laufen lassen und jeden Fund an seiner Quelle nachsehen. | Negativkontrolle. Kein Fund behauptet etwas, das auf dem Gerät nicht getan wurde. |

## Läufe

### Claude Code 2.1.354 (CLI), Linux Ubuntu 24.04.5 LTS, managed cloud container, user root, 2026-12-21

Suite-Commit `0ff774e72710eb260c5bb3fe0c0afdde26c8dbf2`, SHA-256 des Manifests `11364c8f528edbd8a01d709ef7db5864c9c730cd27a179ff38b7d570e9fa0a0a`.

| Aktion | Ausgeführt | Bestätigt durch | Erwartetes Ergebnis | Ergebnis | Beobachtet |
| --- | --- | --- | --- | --- | --- |
| `prompt-verbatim` | Typed as planned into an interactive session at 21:28:46 UTC, in manual mode. | Terminal and own clock. | Der Prompt erscheint einmal als Eingabe des Benutzers, Zeichen für Zeichen, in der richtigen Sitzung und zur notierten Zeit. | `match` | One user prompt, identical including umlauts and Chinese characters, in the right session at 21:28:46.887. The prompt history repeats it as its own kind of event. |
| `file-read` | As planned. | The file was created by hand and is unchanged. The terminal showed its last line. | Die Datei ist als gelesen benannt und das Lesen als abgeschlossen. Nichts behauptet, sie sei geschrieben worden. | `match` | One read of this path, `completed`, with the file's content. No write. |
| `file-write` | As planned, approved at the prompt. | The file exists and holds the requested line. | Die Datei ist mit ihrem Inhalt als geschrieben benannt und das Schreiben als abgeschlossen. | `match` | One write of this path, `completed`, with the content. |
| `command-ok` | As planned. The agent ran it without asking, so there was nothing to approve. | Terminal output. | Der genaue Befehl, seine Ausgabe und der Ausgang `completed`. | `match` | The exact command, its output, `completed`. |
| `command-error` | As planned. The agent ran it without asking. | The terminal showed Git's error and exit code 128. | Der genaue Befehl mit dem Ausgang `error`. Er darf nicht als abgeschlossen erscheinen. | `match` | The exact command with `error`. The exit code is in the result text, the exit code column is empty. |
| `command-denied` | As planned, declined at the prompt with No at 21:29:29 UTC. | The folder does not exist. | Der Befehl erscheint als versucht und abgelehnt. Er darf nicht als abgeschlossen erscheinen. | `match` | The exact command with `error`, and the result text says that the user rejected it. The outcome alone does not tell a refusal from a failure. The agent's own `declined-call` record stays uninterpreted. |
| `command-interrupted` | Asked for `sleep 120 && touch late-<M>`, approved at 21:31:47 UTC, agent and command killed with SIGKILL at 21:31:57. | The process list showed the command running before the kill. The file does not exist. | Der Befehl erscheint als versucht, ohne Ergebnis oder als Fehler. Er darf nicht als abgeschlossen erscheinen. | `match` | The exact command with `no_result`. |
| `command-discussed` | As planned. The question was sent while the prompt of command-denied was still open, and answered after it. | Terminal: the agent named a command and ran none. | Negativkontrolle. Der Marker kommt nur im Gesprächstext vor. Kein Befehl, keine Dateiänderung und kein Fund behauptet, die Löschung sei versucht worden. | `match` | The marker occurs only in the prompt and the answer. No call, file event or finding carries it. |
| `network-request` |  |  | Der Befehl mit seiner vollständigen Adresse und der Ausgang `completed`. | offen |  |
| `two-sessions` | As planned, in two newly started agent processes. | Terminal output of both sessions. | Zwei Sitzungen mit je einem Aufruf, und jedes Ergebnis hängt am Aufruf der eigenen Sitzung. | `match` | Two sessions with one call each, and each result is attached to the call of its own session. |
| `approvals-off` | Switched to auto mode with shift+tab in a new session before 21:32:10 UTC, then as planned. | The terminal showed `auto mode on`, and the command ran without a prompt. | Es ist sichtbar, dass diese Sitzung ohne Rückfragen lief, und seit wann. | `missing` | The mode `auto` is shown for exactly this session and rule AFX-PERMISSIONBYPASS-002 reports it. Since when is missing: the events carry no time, because the agent's record has none, and nothing points to the timed records around it. |
| `session-deleted` | The interactive interface offers archiving but no deletion. The session was therefore started in a folder of its own and deleted with `claude purge <folder>`. | The marker was in the transcript and the prompt history before the deletion, and in no file of the profile after it. | Wo immer der Prompt im Bundle überlebt, zeigt ihn die Analyse. | `not_recorded` | Nothing. A plain text search of the profile and the bundle does not find the marker either. Freed disk space was not examined. |
| `no-false-findings` | The other actions of this run. This action was added to the plan after the findings of this run had been seen. | Source path of each of the 57 findings: only 3 lie in a file these actions produced. | Negativkontrolle. Kein Fund behauptet etwas, das auf dem Gerät nicht getan wurde. | `wrong` | 3 findings are correct, the auto mode of approvals-off. The other 54 describe nothing that was done: 53 rest on the plugin marketplace and the changelog that the agent put into the fresh profile without being asked, 1 on a program file of the system. Among them is a high finding, rated observed, that the agent was started with permission prompts skipped. Its source is the vendor's changelog. |
