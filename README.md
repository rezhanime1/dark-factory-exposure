# Three-Seat Dark Factory: Planner, Builder, Checker

A solo-built three-seat agent factory in one BAND room: Planner splits the
job, Builder builds stage by stage, Checker reruns every check from a clean
state. Built the Exposure fleet-tracker backend with zero budget on
free-tier models.

- **Team:** rezhanime (solo)
- **Track:** Exposure — Dark Factory Hackathon (Starfield Labs × BAND)
- **Deadline:** 22 Dec 2026, 00:00 WIB

## How to read this repository

- `FACTORY.md` — the factory: seats, harness, models, design choices,
  costs, failure handling, and how bad work gets caught.
- `mandates/` — one generic mandate per seat (`planner.md`, `builder.md`,
  `checker.md`), each naming its harness and model.
- `room.json` — unchanged full-session download of the BAND room where the
  seats did the work.
- `usage.json` — models used and spend ($0; token counts were not recorded
  by the custom seat harness, and none are invented).
- `stage-1/` — the one completed stage included in this submission: a
  complete, buildable service with `Dockerfile`, `RUN.md`, and source.
  Stages 2–4 were attempted but are not completed (the Checker failed
  Stage 3 repeatedly, e.g. `POST /releases` returning 500), so they are
  deliberately not included or claimed. The factory is still running and
  this repository will be updated before the deadline if a later stage
  passes the Checker.

## Run a stage

```sh
docker build -t exposure-stage1 stage-1
docker run -d -e PORT=8080 -p 8080:8080 exposure-stage1
curl -fsS http://127.0.0.1:8080/health
```

Zero-dependency Python 3.12; configuration via environment variables only;
no credentials in this repo; no outbound network needed at run time.
