# Single shared image for all three ECS tasks.
# The CMD below is the default (Task 1 / Orchestrator).
# Task 2 and Task 3 override the command in their ECS Task Definitions.
#
#   Task 1 (orchestrator):  uvicorn main:app         --host 0.0.0.0 --port 8000
#   Task 2 (data-agents):   uvicorn data_agents:app  --host 0.0.0.0 --port 8001
#   Task 3 (code-sandbox):  uvicorn code_sandbox:app --host 0.0.0.0 --port 8002

FROM python:3.10-slim

# curl is needed for the ECS health check command in Task Definitions
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only application source — not venv, .env, or notes
COPY main.py data_agents.py code_sandbox.py financial_multi_agent_app.py ./

# Default startup: Task 1 (Orchestrator API)
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
