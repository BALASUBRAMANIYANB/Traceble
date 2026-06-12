#!/bin/bash
echo '======================================'
echo '   TraceBack — Starting services...'
echo '======================================'

# source venv/bin/activate
mkdir -p data/raw data/parsed data/reports report/templates tests

echo '[1/2] Starting API server...'
uvicorn api.main:app --port 8000 --reload &
API_PID=$!
sleep 3

echo '[2/2] Starting dashboard...'
streamlit run dashboard/app.py --server.port 8501 &
DASH_PID=$!

echo ''
echo 'TraceBack is running:'
echo '  API:       http://localhost:8000'
echo '  Dashboard: http://localhost:8501'
echo '  API Docs:  http://localhost:8000/docs'
echo ''
echo 'Press Ctrl+C to stop all services.'

trap 'kill $API_PID $DASH_PID 2>/dev/null' EXIT
wait
