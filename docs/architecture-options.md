# Architecture options: how many ECS tasks?

This document records the isolation decision for deploying a four-component LangGraph
multi-agent system (Supervisor, WebSearchAgent, FinancialAgent, CodeAgent) to AWS ECS
Fargate — the three options considered, and why Option B was built.

---

## The driving constraint

In ECS Fargate, **every container in a task definition shares the same IAM task role.**

That single fact drives the entire design. If `WebSearchAgent` and `FinancialAgent` run in
the same task, they share credentials — either one can read the other's secret. Isolating
secrets between agents therefore means separating them into different *tasks*, not just
different containers or different Python processes.

The agent that matters most here is `CodeAgent`. It runs `PythonREPLTool`, which calls
`exec()` on LLM-generated Python. Any secret reachable from that process should be assumed
readable by generated code.

---

## Option A — Minimum viable (2 tasks)

```
┌─────────────────────────────────────────────────────┐
│  Task 1: Orchestrator                               │
│  (Supervisor + WebSearchAgent + FinancialAgent      │
│   all running in the same LangGraph Python process) │
│                                                     │
│  IAM Role: ai-agent-orchestrator                    │
│  Uses STS AssumeRole at runtime to get scoped       │
│  credentials per-agent operation                    │
│  Network: Private subnet + NAT (external APIs)      │
└─────────────────────────────────────────────────────┘
                          │ internal call
┌─────────────────────────────────────────────────────┐
│  Task 2: CodeAgent Sandbox                          │
│                                                     │
│  IAM Role: ai-agent-code-sandbox (near-zero perms)  │
│  Network: Private subnet, NO outbound egress        │
│  Filesystem: read-only root + tmpfs /tmp only       │
└─────────────────────────────────────────────────────┘
```

The minimum needed to achieve the critical isolation — `CodeAgent` separated from everything
else. WebSearch and Financial get identity separation via runtime STS AssumeRole rather than
separate tasks. Requires the least rework of the existing LangGraph code.

---

## Option B — Built (3 tasks)

```
┌─────────────────────────────────────────────────────┐
│  Task 1: API + Orchestrator                         │
│  FastAPI wrapping LangGraph + Supervisor routing    │
│  IAM Role: ai-agent-orchestrator                    │
│  Network: Private subnet, receives from ALB         │
└─────────────────────────────────────────────────────┘
          │                        │
          ▼                        ▼
┌──────────────────┐    ┌──────────────────────────────┐
│  Task 2:         │    │  Task 3: CodeAgent Sandbox   │
│  Data Agents     │    │                              │
│  WebSearchAgent  │    │  IAM Role: code-sandbox      │
│  FinancialAgent  │    │  NO outbound network         │
│  (in-process)    │    │  Called via ECS Service      │
│                  │    │  Connect (internal only)     │
│  IAM Role:       │    └──────────────────────────────┘
│  ai-agent-data   │
│  (Tavily +       │
│   AlphaVantage   │
│   secrets)       │
└──────────────────┘
```

Splits the HTTP entrypoint from the agent workload. WebSearch and Financial still share a
task because they share a **trust class** — both call read-only external APIs and neither
executes untrusted code. `CodeAgent` is fully isolated.

---

## Option C — Full isolation (5 tasks)

```
Task 1: API Gateway / Entry service
Task 2: Supervisor (routing only, no tool access)
Task 3: WebSearchAgent  (Tavily secret only)
Task 4: FinancialAgent  (AlphaVantage secret only)
Task 5: CodeAgent Sandbox (no secrets, no network)
```

Every agent becomes its own microservice with its own role and no overlap. The LangGraph
graph would dispatch to agents over HTTP. Strongest IAM isolation, highest operational cost,
most code change.

---

## Comparison

| Option | Tasks | Code change | IAM isolation | Complexity |
|---|---|---|---|---|
| A — Minimum | 2 | Minimal | Good (STS at runtime) | Low |
| **B — Built** | **3** | Moderate | Strong | Medium |
| C — Full | 5 | Significant | Strongest | High |

---

## Decision

**Option B.** The critical security boundary — isolating `CodeAgent` from network and AWS API
access — is satisfied by both A and B. B additionally separates the HTTP entrypoint from the
agent workload, which is worth one extra task for operational clarity.

Option C is deliberately deferred. It only becomes worthwhile when WebSearch and Financial
handle data that must not cross-contaminate — for example, different customers' financial
data under separate contractual obligations. Until that is a real requirement, the extra two
tasks buy isolation the data does not need, at permanent operational cost.

The general principle: **identify the constraint, pick the cheapest design that satisfies it,
and do not gold-plate isolation the data does not yet require.**
