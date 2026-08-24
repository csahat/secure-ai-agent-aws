import os
import operator
import functools
from datetime import datetime
from typing import Annotated, Literal, Sequence

from typing_extensions import TypedDict
from pydantic import BaseModel

from dotenv import load_dotenv

load_dotenv()

from langchain_openai import ChatOpenAI
from langchain_community.tools.tavily_search import TavilySearchResults
from langchain_community.utilities.alpha_vantage import AlphaVantageAPIWrapper
from langchain_experimental.tools import PythonREPLTool

from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.messages import AIMessage, HumanMessage, BaseMessage
from langchain_core.tools import tool, BaseTool

from langgraph.graph import StateGraph, START, END
from langgraph.prebuilt import create_react_agent
from langgraph.checkpoint.memory import MemorySaver


# ---------- Tools ----------
@tool
def get_current_date():
    """Returns the current date and time. Use this tool first for any time-based queries."""
    return f"The current date is: {datetime.now().strftime('%d %B %Y')}"


class AlphaVantageQueryRun(BaseTool):
    """Tool that queries the Alpha Vantage API."""
    name: str = "alpha_vantage"
    description: str = (
        "A wrapper around Alpha Vantage API. Useful for getting financial information about stocks, "
        "forex, cryptocurrencies, and economic indicators. Input should be the name of the stock ticker."
    )
    api_wrapper: AlphaVantageAPIWrapper = AlphaVantageAPIWrapper()

    def _run(self, ticker: str) -> str:
        return self.api_wrapper._get_time_series_daily(ticker)


# ---------- Graph State ----------
class AgentState(TypedDict):
    # Use BaseMessage so both HumanMessage and AIMessage fit cleanly
    messages: Annotated[Sequence[BaseMessage], operator.add]
    next: str


# ---------- Agent node helper ----------
def agent_node(state: AgentState, agent, name: str):
    result = agent.invoke({"messages": state["messages"]})
    return {
        "messages": [AIMessage(content=result["messages"][-1].content, name=name)]
    }


# ---------- Supervisor schema ----------
class RouteResponse(BaseModel):
    next: Literal["FINISH", "WebSearchAgent", "FinancialAgent", "CodeAgent"]


def build_graph():
    llm = ChatOpenAI(
        model=os.getenv("OPENAI_MODEL", "gpt-4o"),
        temperature=0,
    )

    # Tools
    tavily_tool = TavilySearchResults(max_results=5)
    alpha_vantage_tool = AlphaVantageQueryRun()
    python_repl_tool = PythonREPLTool()

    # Agents
    web_search_agent = create_react_agent(
        llm,
        tools=[tavily_tool, get_current_date],
        prompt=(
            "You are a web search agent. Your role is to use web search tools to find information "
            "and return comprehensive answers to queries."
        ),
    )

    financial_agent = create_react_agent(
        llm,
        tools=[alpha_vantage_tool, get_current_date],
        prompt=(
            "You are a financial analysis agent. Your role is to use the Alpha Vantage tool to gather "
            "financial data and provide concise, informative answers. "
            "Do not generate charts or plots. Only use the tools provided to you and return a clear, "
            "text-based analysis or result."
        ),
    )

    code_agent = create_react_agent(
        llm,
        tools=[python_repl_tool],
        prompt=(
            "You are a visualization agent. Your role is to create visual representations of data using Python. "
            "Only use the Python REPL tool provided to generate plots, charts, or other visualizations. "
            "Do not perform any data analysis or gather information. Your sole purpose is to take the given data "
            "and create appropriate visualizations. Return the code for the visualization without executing it."
        ),
    )

    # Supervisor setup
    members = {
        "WebSearchAgent": "An agent that performs web searches to gather information",
        "FinancialAgent": "An agent that analyzes financial data using the Alpha Vantage tool",
        "CodeAgent": "An agent that executes Python code and performs computations (e.g., plots/tables)",
    }

    members_description = "\n".join([f"- {k}: {v}" for k, v in members.items()])
    options = ["FINISH"] + list(members.keys())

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

    supervisor_prompt = ChatPromptTemplate.from_messages(
        [
            ("system", system_prompt),
            MessagesPlaceholder(variable_name="messages"),
            ("system", "Based on the conversation, who should act next? Choose one of: {options}"),
        ]
    ).partial(options=str(options))

    def supervisor_agent(state: AgentState):
        supervisor_chain = supervisor_prompt | llm.with_structured_output(RouteResponse)
        # must return dict-like with key "next" (RouteResponse behaves like object; coerce to dict)
        resp = supervisor_chain.invoke(state)
        return {"next": resp.next}

    # Build nodes
    web_search_node = functools.partial(agent_node, agent=web_search_agent, name="WebSearchAgent")
    financial_node = functools.partial(agent_node, agent=financial_agent, name="FinancialAgent")
    code_node = functools.partial(agent_node, agent=code_agent, name="CodeAgent")

    # Graph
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
    graph = workflow.compile(checkpointer=memory)
    return graph


def run_once(graph, user_text: str, thread_id: str = "default"):
    inputs = {"messages": [HumanMessage(content=user_text)]}
    config = {"configurable": {"thread_id": thread_id}}
    return graph.invoke(inputs, config=config)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Multi-agent financial analysis (LangGraph) - CLI")
    parser.add_argument("--query", required=True, help="User query text")
    parser.add_argument("--thread-id", default="default", help="Conversation thread id")
    args = parser.parse_args()

    g = build_graph()
    out = run_once(g, args.query, thread_id=args.thread_id)

    # Print the latest assistant message content
    last_msg = out["messages"][-1]
    print(getattr(last_msg, "content", last_msg))
