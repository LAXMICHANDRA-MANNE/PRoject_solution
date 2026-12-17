#!/usr/bin/env bash
set -u

PROJECT_DIR="/Users/chandanmanne/Desktop/INFOSYS_PRO/smart_data_masking"
DATA_PACK_DIR="/Users/chandanmanne/Desktop/INFOSYS_PRO/Problem_statement_requirement/B1_Smart_Data_Masking_PII"

echo "=== Smart Data Masking System (BFSI-01) Launcher ==="

# 1. Start Docker Postgres 16 + MySQL 8.0 if Docker Desktop is available
if command -v docker >/dev/null 2>&1; then
    if ! docker info >/dev/null 2>&1; then
        echo "[1/4] Docker daemon is not running. Opening Docker Desktop..."
        open -a Docker 2>/dev/null || true
        for i in $(seq 1 30); do
            if docker info >/dev/null 2>&1; then
                break
            fi
            sleep 2
        done
    fi

    if docker info >/dev/null 2>&1; then
        echo "[1/4] Starting PostgreSQL 16 & MySQL 8.0 containers..."
        (cd "$DATA_PACK_DIR" && docker compose up -d)
        echo "      Waiting for Postgres (127.0.0.1:55432) and MySQL (127.0.0.1:53306) to become healthy..."
        for i in $(seq 1 90); do
            HEALTHY_COUNT=$( (cd "$DATA_PACK_DIR" && docker compose ps 2>/dev/null) | grep -c "(healthy)" || true )
            if [ "$HEALTHY_COUNT" -ge 2 ]; then
                echo "      PostgreSQL and MySQL are healthy!"
                break
            fi
            sleep 2
        done
    else
        echo "[1/4] Docker Desktop did not start in time; continuing with SQLite backend."
    fi
else
    echo "[1/4] Docker not found; continuing with SQLite backend."
fi

cd "$PROJECT_DIR" || exit 1

# 2. Capture fresh verification evidence (pytest + confusion matrix + latency + DB status)
echo "[2/4] Refreshing verification report (docs/VERIFICATION_EVIDENCE.md)..."
.venv/bin/python scripts/run_evidence_report.py || true

# 3. Start FastAPI + JWT gateway in background and wait until /health responds
echo "[3/4] Starting FastAPI + JWT gateway on http://127.0.0.1:8000 ..."
.venv/bin/uvicorn src.api.app:app --host 127.0.0.1 --port 8000 >/tmp/saffron_api.log 2>&1 &
API_PID=$!

cleanup() {
    echo ""
    echo "Stopping FastAPI gateway (PID $API_PID)..."
    kill "$API_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for i in $(seq 1 20); do
    if curl -sSf http://127.0.0.1:8000/health >/dev/null 2>&1; then
        echo "      FastAPI gateway is UP!"
        break
    fi
    sleep 0.5
done

# 4. Launch Streamlit dashboard in foreground
echo "[4/4] Launching Streamlit Role-Switcher Dashboard on http://127.0.0.1:8501 ..."
.venv/bin/streamlit run ui/app.py --server.address 127.0.0.1 --server.port 8501
