# Exposure — Stage 1

Zero-dependency Python 3.12 HTTP service (`ThreadingHTTPServer` + SQLite WAL `synchronous=FULL` + in-memory mirror).

## Build and Run (Docker)

```bash
docker build -t exposure-stage1 .
docker run -d --name exposure-stage1 -e PORT=8080 -p 8080:8080 -v exposure-stage1-data:/app/data exposure-stage1
```

Wait for health check:

```bash
curl -fsS http://127.0.0.1:8080/health
```

## Run Locally (Python 3.12)

```bash
PORT=8080 EXPOSURE_DB_PATH=./data/exposure.db python3 -u server.py
```

## Run Verification Suite

```bash
python3 -u test_stage1.py
```
