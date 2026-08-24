"""
Task 3: CodeAgent Sandbox
Internal FastAPI service hosting the CodeAgent (PythonREPLTool).
Called exclusively by Task 1 (Orchestrator) via ECS Service Connect.

IAM Role: ai-agent-code-sandbox  (near-zero AWS permissions)
Network:  Private subnet, NO outbound egress (security group blocks all egress)
Filesystem: read-only root filesystem + tmpfs mounted at /tmp
Secrets:  OPENAI_API_KEY only (needed to call the LLM)
"""

import os
from typing import List, Optional

from fastapi import FastAPI
from pydantic import BaseModel
from dotenv import load_dotenv

from langchain_openai import ChatOpenAI
from langchain_experimental.tools import PythonREPLTool
from langchain_core.messages import HumanMessage, AIMessage
from langgraph.prebuilt import create_react_agent

load_dotenv()

app = FastAPI(title="Code Agent Sandbox")


# ---------- Agent (built once at startup) ----------

_llm = ChatOpenAI(model=os.getenv("OPENAI_MODEL", "gpt-4o"), temperature=0)

code_agent = create_react_agent(
    _llm,
    tools=[PythonREPLTool()],
    prompt=(
        "You are a visualization agent. Your role is to create visual representations of data using Python. "
        "Only use the Python REPL tool provided to generate plots, charts, or other visualizations. "
        "Do not perform any data analysis or gather information. Your sole purpose is to take the given data "
        "and create appropriate visualizations. Return the code for the visualization without executing it."
    ),
)


# ---------- Request / Response models ----------

class AgentMessage(BaseModel):
    role: str           # "human" or "ai"
    content: str
    name: Optional[str] = None


class RunRequest(BaseModel):
    messages: List[AgentMessage]


class RunResponse(BaseModel):
    result: str


# ---------- Helpers ----------

def to_lc_messages(messages: List[AgentMessage]):
    """Deserialize plain dicts from Task 1 back into LangChain message objects."""
    out = []
    for m in messages:
        if m.role == "human":
            out.append(HumanMessage(content=m.content))
        else:
            out.append(AIMessage(content=m.content, name=m.name))
    return out


# ---------- Endpoints ----------

@app.post("/run", response_model=RunResponse)
def run_code(req: RunRequest) -> RunResponse:
    result = code_agent.invoke({"messages": to_lc_messages(req.messages)})
    return RunResponse(result=result["messages"][-1].content)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
