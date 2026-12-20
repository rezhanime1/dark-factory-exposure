# FACTORY.md — Three-Seat Dark Factory (rezhanime, solo)

A solo-built three-seat agent factory in one BAND room, built and run on a
zero budget: free-tier models only, no paid services, no card anywhere.
It built the Exposure fleet-tracker backend stage by stage.

## The band

| Seat | Mandate | Harness | Model |
| --- | --- | --- | --- |
| Planner (Lead) | `mandates/planner.md` | Custom ACP seat (`gemini_acp_seat.py`) | `gemini-3-flash-preview` |
| Builder | `mandates/builder.md` | Custom ACP seat (`gemini_acp_seat.py`) | `gemini-3-flash-preview` |
| Checker (Tester) | `mandates/checker.md` | Custom ACP seat (`gemini_acp_seat.py`) | `gemini-3-flash-preview` |

All three seats share one harness and one primary model; what differs is the
mandate. Each mandate is generic — it describes how the factory works, never
the track — so the same three files could be pointed at a different problem.
All task-specific detail lives in the job messages posted in the room.

### Why a custom ACP seat

The seats first ran on a hosted coding-agent harness. Its free quota ran out
mid-build-week (reset after the deadline), so the factory moved to a small
custom ACP seat: a Python process per seat that receives the room message,
calls the model API, and acts through explicit `read` / `list` / `write` /
`run` action blocks in its reply. Per-seat conversation history is kept on
disk. This kept the factory running at $0 and made every seat action visible
in the room log.

### Models and fallbacks (honest list)

- Primary: `gemini-3-flash-preview` via Google AI Studio free tier — all
  three seats.
- First fallback, when the primary returns quota/rate-limit errors:
  `ernie-5.5-flash-preview:free` via CrowLLM free tier.
- Second fallback: `openai/gpt-oss-120b` via Groq free tier.

Fallbacks are weaker at large edits; they exist so a quota wall pauses the
factory instead of killing it. Total model spend for the whole run: **$0**.
Token counts were not recorded by the custom harness, so `usage.json`
reports models, roles and spend without invented token figures (the
participant guide asks non-Claude-Code/Codex seats to report in FACTORY.md).

## How work flows

1. A person posts the job in the room, addressed to the Planner. That
   dispatch is the only human input per stage.
2. Planner splits the job into ordered stages; each stage goes to the
   Builder with its expected result and the check that must pass.
3. Builder builds one stage in its own complete, buildable folder, then
   hands it to the Checker with the exact commands it ran and their output.
4. Checker reruns the checks itself from a clean state. It does not trust
   the Builder's summary and does not fix code. Pass goes to the Planner;
   fail goes back to the Builder with the failing output attached.
5. Planner closes stages, replans when a stage comes back, and posts the
   final handover summary.

### Handoffs, and one honest wart

Handoffs are addressed messages in the room (`@[[participant-id]]` mentions).
During the run we found that seat-to-seat mentions written in a message body
were not registered by the runtime as mentions, so the addressed seat never
started a turn — the dispatch sat in the room unanswered. The workaround,
used transparently in the room, was a human relay: the human re-posted the
Planner's already-written dispatch, verbatim, addressed to the intended seat,
with no added steering, hints, or scope changes. Infrastructure recovery
notes (restarting seats after the host VM was replaced) were likewise posted
openly to the Planner. Both are visible in `room.json`; nothing was steered
off-log.

A second pacing rule mattered on free tiers: only one seat calls the model
at a time (a global file lock, minimum gap between calls, backoff on
rate-limit), so three seats do not burn one shared quota in parallel.

## How the factory catches bad work

The Checker is a separate seat with a mandate to rerun, not to believe.
It caught real regressions during the run, for example:

- Stage 2 initially passed its own checks while silently breaking Stage 1
  behaviour; the Checker reran the Stage 1 suite inside the Stage 2 folder,
  it failed, and the stage went back to the Builder instead of closing.
- A Stage 1 latency check failed its budget after a functional pass, so the
  stage was reopened for a fix rather than accepted on the earlier pass.
- A Stage 3 server crash under test was reported as a fail with the failing
  output attached, and the fix loop stayed with the Builder.

## The service it built

Exposure: a backend that tracks which software a deployment fleet runs,
which published security advisories expose it, and which upgrades to make
each day with the maintenance slots available. Zero-dependency Python 3.12
(`ThreadingHTTPServer` + SQLite), one complete folder per stage, each with
its own `Dockerfile` and `RUN.md`:

- `stage-1/` — deployments, releases, advisories, scans, exposures with
  fix-by day, daily patch plan. This is the completed stage included in
  this submission (internal suite 7/7; official sample suite 8/8 on
  17 Dec).
- Stages 2–4 were attempted (four ecosystems/dashboard, dependencies/
  history, changed advisories) but are NOT completed: the Checker failed
  Stage 3 repeatedly (auth ordering, missing export endpoint,
  `POST /releases` 500), so no later stage is included or claimed here.
  The factory keeps running until the deadline; this repo is updated if
  a later stage passes the Checker.

Build and run (per stage folder):

```sh
docker build -t exposure-stage1 stage-1
docker run -d -e PORT=8080 -p 8080:8080 exposure-stage1
curl -fsS http://127.0.0.1:8080/health
```

Configuration is environment variables only; no keys or credentials in the
repo. The service needs no outbound network at run time.

## Evidence in this repo

- `mandates/` — the three generic seat mandates, each naming its harness
  and model.
- `room.json` — the unchanged full-session download of the BAND room that
  produced this code (refreshed at the end of the run).
- `usage.json` — models used and spend ($0); see the note inside.
- `stage-1/` — the completed stage's code, as produced by the factory.

## What it cost

- Money: $0. BAND free tier, free-tier model APIs, one small Linux VM.
- Time: build week, with the factory running in the background and a human
  watchdog only reviving infrastructure (tunnel/daemon/seats) after host
  replacements and relaying dispatches verbatim as described above.
- The real cost was reliability: free quotas, rate limits, and a host that
  replaced itself roughly every half hour. The design answers were pacing,
  fallbacks, per-seat history on disk, and a Checker that reruns everything
  from a clean state so a revived factory never trusts stale claims.
