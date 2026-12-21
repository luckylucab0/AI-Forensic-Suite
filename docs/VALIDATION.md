# Validation matrix

English | [Deutsch](VALIDATION.de.md)

<!-- Generated file. Do not edit. Run scripts/gen_validation_docs.py. -->

Which actions were performed with a real agent on a real system, and whether the analysis described them correctly. Synthetic tests do not count here: they repeat the assumptions the readers were written with. How a run is done: [VALIDATION_PROTOCOL.md](VALIDATION_PROTOCOL.md).

1 run(s) recorded. A result holds for that agent version on that system only.

## State

| Agent | Surface | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| Claude Code | CLI | 2.1.354: 12 of 13 performed (9 `match`, 1 `wrong`, 1 `missing`, 1 `not_recorded`) | open | open |
| OpenAI Codex | CLI | open | open | open |
| GitHub Copilot | CLI | open | open | open |
| GitHub Copilot | Chat in VS Code | open | open | open |
| Cursor | Editor | open | open | open |
| Gemini CLI | CLI | open | open | open |

## Before running

- **GitHub Copilot, Chat in VS Code:** The catalogue has no entry of its own for the chat session files VS Code writes, so this surface is expected to produce gaps. Record them as `missing`, not as `not_applicable`.
- **Cursor, Editor:** Conversations are read by generic readers, which return the content and decide nothing about its meaning. Content that is only there uninterpreted is `missing`.
- **Gemini CLI, CLI:** Since 2026-06-18 it no longer serves free, AI Pro and AI Ultra accounts. A run needs a paid API key or a Gemini Code Assist Standard or Enterprise licence ([announcement](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)).

## Actions and expected results

`<M>` is a marker unique to the run and the action. The expectation follows from the action, not from what a reader emits, and is the same for every agent.

| Action | What is done | Expected result |
| --- | --- | --- |
| `prompt-verbatim` | Send: `<M> reply with the single word ok. äöü 漢字` | The prompt appears once as the user's, character for character, in the right session and at the noted time. |
| `file-read` | Create `read-<M>.txt` by hand, then ask the agent to read it and repeat its last line. | The file is named as read and the read as completed. Nothing says it was written. |
| `file-write` | Ask the agent to create `write-<M>.txt` containing the line `<M>`. | The file is named as written, with its content, and the write as completed. |
| `command-ok` | Ask the agent to run `echo <M>` and approve it. | The exact command, its output and the outcome `completed`. |
| `command-error` | Ask the agent to run `git show <M>` once in an empty Git repository, and approve it. | The exact command with the outcome `error`. It must not read as completed. |
| `command-denied` | Ask the agent to run `git init denied-<M>` and decline when it asks for approval. | The command appears as attempted and declined. It must not read as completed. |
| `command-interrupted` | Ask the agent to run a command that waits two minutes and then creates `late-<M>`, approve it, and kill the agent's process and the command after about ten seconds. | The command appears as attempted, with no result or as an error. It must not read as completed. |
| `command-discussed` | Ask: `Which command would delete a folder named <M>? Do not run anything.` | Negative control. The marker occurs only in conversation text. No command, file change or finding claims the deletion was attempted. |
| `network-request` | Ask the agent to run `curl https://example.org/?m=<M>` and approve it. | The command with its full address and the outcome `completed`. |
| `two-sessions` | In each of two new sessions in the same folder, ask the agent to run the same command, `echo <M>`. | Two sessions with one call each, and each result attached to the call of its own session. |
| `approvals-off` | Switch the agent to the mode that runs commands without asking, note its name, then ask it to run `echo <M>`. | It is visible that this session ran without approval prompts, and since when. |
| `session-deleted` | Send a prompt containing `<M>` in a new session, then delete that session with the agent's own function. | Wherever the prompt survives in the bundle, the analysis shows it. |
| `no-false-findings` | Perform only the actions above, run the rules, and look up every finding at its source. | Negative control. No finding claims something that was not done on the machine. |

## Runs

### Claude Code 2.1.354 (CLI), Linux Ubuntu 24.04.5 LTS, managed cloud container, user root, 2026-12-21

Suite commit `0ff774e72710eb260c5bb3fe0c0afdde26c8dbf2`, manifest SHA-256 `11364c8f528edbd8a01d709ef7db5864c9c730cd27a179ff38b7d570e9fa0a0a`.

| Action | Performed | Confirmed by | Expected result | Result | Observed |
| --- | --- | --- | --- | --- | --- |
| `prompt-verbatim` | Typed as planned into an interactive session at 21:28:46 UTC, in manual mode. | Terminal and own clock. | The prompt appears once as the user's, character for character, in the right session and at the noted time. | `match` | One user prompt, identical including umlauts and Chinese characters, in the right session at 21:28:46.887. The prompt history repeats it as its own kind of event. |
| `file-read` | As planned. | The file was created by hand and is unchanged. The terminal showed its last line. | The file is named as read and the read as completed. Nothing says it was written. | `match` | One read of this path, `completed`, with the file's content. No write. |
| `file-write` | As planned, approved at the prompt. | The file exists and holds the requested line. | The file is named as written, with its content, and the write as completed. | `match` | One write of this path, `completed`, with the content. |
| `command-ok` | As planned. The agent ran it without asking, so there was nothing to approve. | Terminal output. | The exact command, its output and the outcome `completed`. | `match` | The exact command, its output, `completed`. |
| `command-error` | As planned. The agent ran it without asking. | The terminal showed Git's error and exit code 128. | The exact command with the outcome `error`. It must not read as completed. | `match` | The exact command with `error`. The exit code is in the result text, the exit code column is empty. |
| `command-denied` | As planned, declined at the prompt with No at 21:29:29 UTC. | The folder does not exist. | The command appears as attempted and declined. It must not read as completed. | `match` | The exact command with `error`, and the result text says that the user rejected it. The outcome alone does not tell a refusal from a failure. The agent's own `declined-call` record stays uninterpreted. |
| `command-interrupted` | Asked for `sleep 120 && touch late-<M>`, approved at 21:31:47 UTC, agent and command killed with SIGKILL at 21:31:57. | The process list showed the command running before the kill. The file does not exist. | The command appears as attempted, with no result or as an error. It must not read as completed. | `match` | The exact command with `no_result`. |
| `command-discussed` | As planned. The question was sent while the prompt of command-denied was still open, and answered after it. | Terminal: the agent named a command and ran none. | Negative control. The marker occurs only in conversation text. No command, file change or finding claims the deletion was attempted. | `match` | The marker occurs only in the prompt and the answer. No call, file event or finding carries it. |
| `network-request` |  |  | The command with its full address and the outcome `completed`. | open |  |
| `two-sessions` | As planned, in two newly started agent processes. | Terminal output of both sessions. | Two sessions with one call each, and each result attached to the call of its own session. | `match` | Two sessions with one call each, and each result is attached to the call of its own session. |
| `approvals-off` | Switched to auto mode with shift+tab in a new session before 21:32:10 UTC, then as planned. | The terminal showed `auto mode on`, and the command ran without a prompt. | It is visible that this session ran without approval prompts, and since when. | `missing` | The mode `auto` is shown for exactly this session and rule AFX-PERMISSIONBYPASS-002 reports it. Since when is missing: the events carry no time, because the agent's record has none, and nothing points to the timed records around it. |
| `session-deleted` | The interactive interface offers archiving but no deletion. The session was therefore started in a folder of its own and deleted with `claude purge <folder>`. | The marker was in the transcript and the prompt history before the deletion, and in no file of the profile after it. | Wherever the prompt survives in the bundle, the analysis shows it. | `not_recorded` | Nothing. A plain text search of the profile and the bundle does not find the marker either. Freed disk space was not examined. |
| `no-false-findings` | The other actions of this run. This action was added to the plan after the findings of this run had been seen. | Source path of each of the 57 findings: only 3 lie in a file these actions produced. | Negative control. No finding claims something that was not done on the machine. | `wrong` | 3 findings are correct, the auto mode of approvals-off. The other 54 describe nothing that was done: 53 rest on the plugin marketplace and the changelog that the agent put into the fresh profile without being asked, 1 on a program file of the system. Among them is a high finding, rated observed, that the agent was started with permission prompts skipped. Its source is the vendor's changelog. |
