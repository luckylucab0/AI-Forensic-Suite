# Validation matrix

English | [Deutsch](VALIDATION.de.md)

<!-- Generated file. Do not edit. Run scripts/gen_validation_docs.py. -->

Which actions were performed with a real agent on a real system, and whether the analysis described them correctly. Synthetic tests do not count here: they repeat the assumptions the readers were written with. How a run is done: [VALIDATION_PROTOCOL.md](VALIDATION_PROTOCOL.md).

**No real run has been recorded yet. Nothing on this page is validated.**

## State

| Agent | Surface | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| Claude Code | CLI | open | open | open |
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
