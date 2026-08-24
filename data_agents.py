"""
Task 2: Data Agents Service
Internal FastAPI service hosting WebSearchAgent and FinancialAgent.
Called exclusively by Task 1 (Orchestrator) via ECS Service Connect.

IAM Role: ai-agent-data
Network:  Private subnet, NO public ingress (Service Connect only)
Secrets:  OPENAI_API_KEY, TAVILY_API_KEY, ALPHAVANTAGE_API_KEY
"""

import os
from datetime import datetime
from typing import List, Optional

from fastapi import FastAPI
from pydantic import BaseModel
from dotenv import load_dotenv

from langchain_openai import ChatOpenAI
from langchain_community.tools.tavily_search import TavilySearchResults
from langchain_community.utilities.alpha_vantage import AlphaVantageAPIWrapper
from langchain_core.messages import HumanMessage, AIMessage
from langchain_core.tools import tool, BaseTool
from langgraph.prebuilt import create_react_agent

load_dotenv()

app = FastAPI(title="Data Agents Service")


# ---------- Tools ----------

@tool
def get_current_date() -> str:
    """Returns the current date and time. Use this tool first for any time-based queries."""
    return f"The current date is: {datetime.now().strftime('%d %B %Y')}"


class AlphaVantageQueryRun(BaseTool):
    """Tool that queries the Alpha Vantage API for daily stock time-series data."""
    name: str = "alpha_vantage"
    description: str = (
        "A wrapper around Alpha Vantage API. Useful for getting financial information about stocks, "
        "forex, cryptocurrencies, and economic indicators. Input should be the stock ticker symbol."
    )
    api_wrapper: AlphaVantageAPIWrapper = AlphaVantageAPIWrapper()

    def _run(self, ticker: str) -> str:
        return self.api_wrapper._get_time_series_daily(ticker)


# ---------- Agents (built once at startup) ----------

_llm = ChatOpenAI(model=os.getenv("OPENAI_MODEL", "gpt-4o"), temperature=0)

web_search_agent = create_react_agent(
    _llm,
    tools=[TavilySearchResults(max_results=5), get_current_date],
    prompt=(
        "You are a web search agent. Your role is to use web search tools to find information "
        "and return comprehensive answers to queries."
    ),
)

financial_agent = create_react_agent(
    _llm,
    tools=[AlphaVantageQueryRun(), get_current_date],
    prompt=(
        "You are a financial analysis agent. Your role is to use the Alpha Vantage tool to gather "
        "financial data and provide concise, informative answers. "
        "Do not generate charts or plots. Only use the tools provided to you and return a clear, "
        "text-based analysis or result."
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

@app.post("/websearch/run", response_model=RunResponse)
def run_websearch(req: RunRequest) -> RunResponse:
    result = web_search_agent.invoke({"messages": to_lc_messages(req.messages)})
    return RunResponse(result=result["messages"][-1].content)


@app.post("/financial/run", response_model=RunResponse)
def run_financial(req: RunRequest) -> RunResponse:
    result = financial_agent.invoke({"messages": to_lc_messages(req.messages)})
    return RunResponse(result=result["messages"][-1].content)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
