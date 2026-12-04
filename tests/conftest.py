"""
Test setup. Runs before any test module imports deploy.py.

- DEPLOY_SKIP_DOTENV stops deploy.py from loading the real deploy.env.
- Fake account, region and credentials are forced so nothing can reach a real
  AWS account even if the shell has credentials set. Tests use stub clients.
"""

import json
import os
from pathlib import Path

os.environ["DEPLOY_SKIP_DOTENV"] = "1"
os.environ["AWS_ACCOUNT_ID"] = "111122223333"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ.pop("AWS_SESSION_TOKEN", None)
os.environ.pop("AWS_PROFILE", None)
os.environ["OPENAI_API_KEY"] = "test-openai"
os.environ["TAVILY_API_KEY"] = "test-tavily"
os.environ["ALPHAVANTAGE_API_KEY"] = "test-av"

ACCOUNT = "111122223333"
REGION = "us-east-1"
ROOT = Path(__file__).resolve().parent.parent

TASK_DEF_PATHS = {
    "orchestrator": ROOT / "task-definitions" / "orchestrator.json",
    "data":         ROOT / "task-definitions" / "data-agents.json",
    "sandbox":      ROOT / "task-definitions" / "code-sandbox.json",
}


def load_task_def(task: str) -> dict:
    raw = TASK_DEF_PATHS[task].read_text()
    raw = raw.replace("ACCOUNT_ID", ACCOUNT).replace("REGION", REGION)
    return json.loads(raw)
