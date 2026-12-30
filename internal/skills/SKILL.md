---
name: hvault
description: Save and resume AI agent project handoff state (goal, completed work, relevant files, rationale, remaining tasks) across sessions, IDEs, and machines using hvault MCP tools or CLI. Use when starting a task to check for existing handoffs, inspecting previous handoff versions, pausing or ending a session to save mental state, or handing off work between AI agents.
---

# hvault — `git stash` for AI Agents

`hvault` stores a lightweight, versioned Markdown snapshot (`handoff.md`) capturing **what** the goal is, **what has finished**, **which relevant files** the next agent should explore, **why** decisions were made (and what was rejected), and **what's left** to do — plus attached **scratch and external files** (diagrams, logs, notes, or files outside the repo) up to **100 MB (Free)** or **10 GB (Paid)**.

## Preferred Interface: MCP First, CLI Fallback

1. **Prefer MCP tools** (`hvault_list`, `hvault_pop`, `hvault_push`, `hvault_create`, `hvault_upload_file`, `hvault_list_files`, `hvault_download_file`, `hvault_delete_file`, `hvault_whoami`) whenever the `hvault` MCP server is available in your toolset — no shell calls or manual file edits needed, and `hvault_push` / `hvault_upload_file` auto-create the project if it does not exist.
2. **Fall back to the `hvault` CLI** if MCP tools are not connected in your current environment.

## When to Use `hvault`

- **Starting or resuming work:** Call `hvault_list` / `hvault_pop` (or `hvault list` / `hvault pop <project>`). Read `## Goal`, `## Completed`, `## Relevant Files`, and `## Rationale` so you know what is already done, where to look first, and which approaches were rejected — then start directly on the first unchecked `- [ ]` item in `## Remaining`.
- **Reading a previous handoff version:** If you need to compare against an earlier snapshot or recover context from before the latest push, call `hvault_pop(project, previous=true)` (or `hvault_pop(project, version=N)`) — or run `hvault pop --prev <project>` / `hvault pop --version <n> <project>`.
- **Pausing, switching agents, or hitting context limits:** Call `hvault_push` with the updated `handoff.md` Markdown (or edit `.hvault/<project>/handoff.md` and run `hvault push <project>`).
- **Starting a new multi-session task:** Call `hvault_push` directly (auto-creates on first push) or `hvault_create` / `hvault create <project>`.

## MCP Tools & CLI Equivalent

| Purpose | MCP Tool (Preferred) | CLI Fallback |
| --- | --- | --- |
| List projects | `hvault_list()` | `hvault list` |
| Read latest handoff | `hvault_pop(project)` | `hvault pop <project>` |
| Read previous handoff (`latest - 1`) | `hvault_pop(project, previous=true)` | `hvault pop --prev <project>` |
| Read specific historical version | `hvault_pop(project, version=N)` | `hvault pop --version <n> <project>` |
| Save immutable snapshot | `hvault_push(project, markdown, agent?)` | Edit `.hvault/<project>/handoff.md`, then `hvault push [--agent <name>] <project>` |
| Create project template | `hvault_create(project, agent?)` | `hvault create [--agent <name>] <project>` |
| Upload scratch or external file | `hvault_upload_file(project, local_path\|content, remote_path?, category?)` | `hvault upload [--as <path>] <project> <local-path>` |
| List attached files | `hvault_list_files(project)` | `hvault files <project>` |
| Download attached file(s) | `hvault_download_file(project, remote_path, local_path?)` | `hvault download [--out <path>] <project> [remote-path]` |
| Delete attached file | `hvault_delete_file(project, remote_path)` | `hvault rm <project> <remote-path>` |
| Check account, storage & retention | `hvault_whoami()` | `hvault whoami` |

## Canonical `handoff.md` Structure

Keep `handoff.md` concise, plain Markdown with these sections so the next agent can orient immediately:

```markdown
# Project: <project>
Status: paused | active | done
Last agent: <your-agent-name>
Updated: <RFC3339 UTC timestamp>

## Goal
One concise sentence describing the target outcome.

## Completed
- Concise bullet list of milestones/changes already finished.
- Include verification status (e.g. tests passing, migrations applied).

## Relevant Files
- path/to/core_file.go — Brief note on what this file does and what is in progress here.
- path/to/test_file.go — Key test coverage or failing test to inspect next.

## Rationale (Why we did it this way)
- Key decision made and the reason behind it.
- Rejected approach so the next agent does not repeat it.

## Remaining
- [ ] First concrete step for the next agent
- [ ] Second step
```

## Rules

- **Never put secrets in `handoff.md`.** Do not paste API keys, passwords, bearer tokens, or private keys into handoff notes.
- **Keep handoffs crisp.** Record what finished, which files matter, the *why*, and the next concrete `- [ ]` step — do not dump full chat transcripts or raw diffs.
- **Every push is immutable.** You can safely push updates at any milestone and always read back earlier versions with `--prev` / `--version <n>`.
