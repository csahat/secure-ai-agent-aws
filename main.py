"""
Task 1: API + Orchestrator
FastAPI entry point wrapping LangGraph Supervisor routing.
Delegates agent work to Task 2 (data-agents) and Task 3 (code-sandbox)
via ECS Service Connect internal HTTP calls.

IAM Role: ai-agent-orchestrator
Network:  Private subnet, receives traffic from ALB
Secrets:  OPENAI_API_KEY only
"""

import os
import operator
import functools
from typing import Annotated, Literal, Sequence, List, Optional

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing_extensions import TypedDict
from dotenv import load_dotenv

from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.messages import AIMessage, HumanMessage, BaseMessage
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver

load_dotenv()

# ECS Service Connect internal addresses — set in the Task Definition environment block.
# Locally, point these at http://localhost:8001 and http://localhost:8002 for dev.
DATA_AGENTS_URL: str = os.environ["DATA_AGENTS_URL"]   # e.g. http://data-agents:8001
CODE_AGENT_URL: str = os.environ["CODE_AGENT_URL"]     # e.g. http://code-sandbox:8002

app = FastAPI(title="AI Agent Orchestrator")


# ---------- Shared state ----------

class AgentState(TypedDict):
    messages: Annotated[Sequence[BaseMessage], operator.add]
    next: str


class RouteResponse(BaseModel):
    next: Literal["FINISH", "WebSearchAgent", "FinancialAgent", "CodeAgent"]


# ---------- Message serialization ----------

def serialize_messages(messages: Sequence[BaseMessage]) -> List[dict]:
    """Convert LangChain messages to plain dicts for HTTP transport."""
    out = []
    for m in messages:
        if isinstance(m, HumanMessage):
            out.append({"role": "human", "content": m.content, "name": getattr(m, "name", None)})
        elif isinstance(m, AIMessage):
            out.append({"role": "ai", "content": m.content, "name": getattr(m, "name", None)})
    return out


# ---------- HTTP agent node ----------

def http_agent_node(state: AgentState, url: str, agent_name: str) -> dict:
    """
    LangGraph node that delegates to a downstream agent service over HTTP.
    Used for all three agent types — routing is handled by different URLs.
    """
    payload = {"messages": serialize_messages(state["messages"])}
    try:
        resp = httpx.post(url, json=payload, timeout=120.0)
        resp.raise_for_status()
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=502, detail=f"{agent_name} returned {e.response.status_code}")
    except httpx.RequestError as e:
        raise HTTPException(status_code=503, detail=f"{agent_name} unreachable: {e}")
    content = resp.json()["result"]
    return {"messages": [AIMessage(content=content, name=agent_name)]}


# ---------- Graph ----------

def build_graph():
    llm = ChatOpenAI(model=os.getenv("OPENAI_MODEL", "gpt-4o"), temperature=0)

    members = {
        "WebSearchAgent": "An agent that performs web searches to gather information",
        "FinancialAgent": "An agent that analyzes financial data using the Alpha Vantage tool",
        "CodeAgent": "An agent that executes Python code and performs computations (e.g., plots/tables)",
    }

    options = ["FINISH"] + list(members.keys())
    members_description = "\n".join([f"- {k}: {v}" for k, v in members.items()])

    system_prompt = (
        "You are a highly efficient supervisor managing a collaborative conversation between specialized agents:\n"
        f"{members_description}\n"
        "Your role is to:\n"
        "1. Analyze the user's request and the ongoing conversation.\n"
        "2. Determine which agent is best suited to handle the next task.\n"
        "3. Ensure a logical flow of information and task execution.\n"
        "4. Correctly detect task completion and respond with 'FINISH'.\n"
        "5. Facilitate seamless transitions between agents as needed.\n"
        "6. Conclude the process by responding with 'FINISH' when all objectives are met.\n"
    )

    supervisor_prompt = ChatPromptTemplate.from_messages([
        ("system", system_prompt),
        MessagesPlaceholder(variable_name="messages"),
        ("system", "Based on the conversation, who should act next? Choose one of: {options}"),
    ]).partial(options=str(options))

    def supervisor_agent(state: AgentState) -> dict:
        chain = supervisor_prompt | llm.with_structured_output(RouteResponse)
        resp = chain.invoke(state)
        return {"next": resp.next}

    # Each agent node is an HTTP call to the appropriate downstream service.
    web_search_node = functools.partial(
        http_agent_node,
        url=f"{DATA_AGENTS_URL}/websearch/run",
        agent_name="WebSearchAgent",
    )
    financial_node = functools.partial(
        http_agent_node,
        url=f"{DATA_AGENTS_URL}/financial/run",
        agent_name="FinancialAgent",
    )
    code_node = functools.partial(
        http_agent_node,
        url=f"{CODE_AGENT_URL}/run",
        agent_name="CodeAgent",
    )

    workflow = StateGraph(AgentState)
    workflow.add_node("WebSearchAgent", web_search_node)
    workflow.add_node("FinancialAgent", financial_node)
    workflow.add_node("CodeAgent", code_node)
    workflow.add_node("Supervisor", supervisor_agent)

    for member in members:
        workflow.add_edge(member, "Supervisor")

    conditional_map = {member: member for member in members}
    conditional_map["FINISH"] = END
    workflow.add_conditional_edges("Supervisor", lambda x: x["next"], conditional_map)
    workflow.add_edge(START, "Supervisor")

    memory = MemorySaver()
    return workflow.compile(checkpointer=memory)


# Graph is built once at container startup.
graph = build_graph()


# ---------- API ----------

class QueryRequest(BaseModel):
    query: str
    thread_id: str = "default"


class QueryResponse(BaseModel):
    thread_id: str
    response: str


@app.post("/query", response_model=QueryResponse)
def query(req: QueryRequest) -> QueryResponse:
    inputs = {"messages": [HumanMessage(content=req.query)]}
    config = {"configurable": {"thread_id": req.thread_id}}
    result = graph.invoke(inputs, config=config)
    return QueryResponse(
        thread_id=req.thread_id,
        response=result["messages"][-1].content,
    )


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
