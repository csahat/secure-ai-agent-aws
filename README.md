# Secure multi-agent AI on AWS

A production-shaped reference architecture for running LLM agents on AWS without letting them
inherit each other's credentials — deployed on ECS Fargate with per-agent IAM isolation.

**Christianto Kurniawan** · Singapore (UTC+8) ·
[LinkedIn](https://www.linkedin.com/in/csahat) ·
[csahat@gmail.com](mailto:csahat@gmail.com)

---

## In one paragraph

AI agents are usually built as one application that happens to have several personalities. In
production they are something riskier: **multiple identities sharing one process.** When a
"generate a chart" agent and a "read the financial API" agent run in the same container, they
run as the same cloud principal — so the charting agent, which executes model-generated Python,
can read the financial API key. This repository takes a working multi-agent application and
splits it across real AWS trust boundaries, so that each agent holds only the credentials its
job requires. It is deployed, running, and its residual risks are documented rather than
claimed away.

---

## Two ways to read this

**If you are evaluating business capability** — read *The problem*, *The decision*, and *What
it cost*. Those three sections contain no AWS jargon and describe how a technical constraint
was turned into a costed choice with a stated trade-off.

**If you are evaluating technical depth** — read *The architecture*, *Trust boundaries*, and
[`docs/`](docs/). Start with [implementation-status.md](docs/implementation-status.md), which
states exactly what is built versus designed.

---

## The problem

Every guide to "securing AI agents" is about prompts: filter the input, filter the output, stop
the model from saying something it should not.

That is a real layer, and it is not this one. Prompt guardrails control **what the model says.**
They do nothing about **what the container can call.** An agent that has been perfectly
instructed to refuse a malicious request is still a process running as an AWS principal, and if
that principal holds every API key in the system, a single successful injection reaches all of
them.

The specific failure mode has a shape:

- One runtime process
- Several tools with different risk profiles
- One cloud identity underneath all of them

Call it **identity collapse.** It is not a prompt engineering problem and it cannot be fixed
with a better system prompt. It is fixed at the infrastructure layer, by making the agents
genuinely separate principals.

This matters commercially because it is the question a security reviewer asks before an agent
goes near customer data — and the answer "we have guardrails on the prompt" does not survive it.

---

## What the application does

A financial research assistant. Ask it a question in plain English and a supervisor model
decides which specialist should answer:

```
"What is Apple's recent stock performance, and chart it?"
    │
    ├─→ FinancialAgent    fetches daily price data (Alpha Vantage)
    ├─→ WebSearchAgent    finds recent context (Tavily)
    └─→ CodeAgent         writes Python to plot it
```

The application is deliberately ordinary — the interesting part is not the agents, it is that
one of them executes generated code and the other two hold API keys, which makes it a realistic
test case for the isolation problem.

### It ran

From CloudWatch, the deployed system serving a request end to end:

```
08:57:13  data-agents    10.0.0.x  "POST /financial/run HTTP/1.1"  200 OK
08:57:22  orchestrator   10.0.0.x  "POST /query HTTP/1.1"          200 OK
```

Two log lines, nine seconds apart, from two different ECS tasks — and between them sits every
boundary this repository is about. The request arrived at the orchestrator from the load
balancer, the supervisor routed it to the financial agent, that call crossed a task boundary
over Service Connect into a container holding a different IAM role and a different set of
secrets, the Alpha Vantage key resolved, and a `200` came back.

Three requests were served across the deployment's lifetime: two succeeded, and one returned
`503` while the load balancer target group was still stabilising after a redeploy. That one is
included here deliberately — a system that never failed is usually a system that was never
really run.

---

## The decision

The constraint that drove everything:

> On ECS Fargate, every container in a task definition shares the same IAM task role.

So isolating secrets between agents means separating them into different **tasks** — which
costs money and operational complexity. Three options were costed:

| Option | Tasks | Isolation | Verdict |
|---|---|---|---|
| A | 2 | Code execution isolated; the two data agents share credentials | Cheapest that solves the critical risk |
| **B** | **3** | Code execution isolated; entrypoint separated from agents | **Built** |
| C | 5 | Every agent its own principal | Deferred — buys isolation the data does not yet need |

Option C is the one that looks best in a security review and is wrong to build today. It
permanently doubles the operational surface to protect against cross-contamination between two
agents that both do the same thing: call read-only public APIs. It becomes correct the moment
those agents handle different customers' data under separate obligations — and not before.

The reasoning in full: [docs/architecture-options.md](docs/architecture-options.md).

**The general move:** find the binding constraint, buy the cheapest design that satisfies it,
and write down the condition that would change the answer. Isolation you cannot justify is
just cost you have not noticed yet.

---

## The architecture

```mermaid
flowchart TB
  User -->|HTTPS| ALB[Application Load Balancer]
  ALB --> Orch["<b>Task 1 — Orchestrator</b><br/>FastAPI + LangGraph Supervisor<br/>role: ai-agent-orchestrator<br/>exec role: ai-agent-orchestrator-exec<br/>secret: OPENAI_API_KEY"]
  Orch -->|Service Connect| Data["<b>Task 2 — Data Agents</b><br/>WebSearch + Financial<br/>role: ai-agent-data<br/>exec role: ai-agent-data-exec<br/>secrets: OPENAI, TAVILY, ALPHAVANTAGE"]
  Orch -->|Service Connect| Sandbox["<b>Task 3 — Code Sandbox</b><br/>Python REPL<br/>role: ai-agent-code-sandbox<br/>exec role: ai-agent-code-sandbox-exec<br/>secret: OPENAI_API_KEY<br/>read-only FS + tmpfs"]
```

Three ECS Fargate services in private subnets, each with its own IAM task role, each receiving
only the secrets its trust class requires. Secrets are injected from Secrets Manager at container
start by each task's **own** ECS execution role, which IAM allows to read only that task's
secrets — they are never in the image, the repository, or an environment file. All six roles
are capped by permissions boundaries and can be assumed only by this account's ECS tasks. AWS API traffic (Secrets Manager, ECR, CloudWatch) stays inside the VPC via
interface endpoints.

**Stack:** LangGraph · FastAPI · ECS Fargate · ECR · IAM · Secrets Manager · ALB · VPC
interface endpoints · CloudWatch Logs · boto3

Provisioning is one script — [`deploy.py`](deploy.py) builds the VPC, subnets, NAT, security
groups, endpoints, IAM roles and boundaries, secrets, ECR repository, cluster, ALB, and all three
services, idempotently — and then proves the IAM isolation with the IAM policy simulator before
it reports success.

---

## Trust boundaries

Status is stated per boundary. "Designed" means written down and not built.

| Boundary | Status | Effect |
|---|---|---|
| One IAM task role per ECS task | **Built** | Containers cannot share AWS credentials |
| Per-task secret injection from Secrets Manager | **Built** | The sandbox never receives Tavily or Alpha Vantage keys |
| One ECS execution role per task | **Built** | IAM, not the task definition, decides which secrets a task can fetch |
| Empty task-role policies | **Built** | No service calls AWS, so no task role can do anything in AWS — including the sandbox's |
| IAM permission boundaries on all six roles | **Built** | A ceiling that survives an over-granted policy |
| Trust policies limited to this account's ECS tasks | **Built** | `aws:SourceAccount` + `aws:SourceArn` — no confused deputy |
| IAM isolation verified on every deploy | **Built** | 138 structural and policy-simulator checks; `deploy.py --verify-only` |
| Private subnets + per-task security groups | **Built** | No public ingress to either agent service |
| Read-only root filesystem + `noexec` tmpfs on the sandbox | **Built** | Generated code cannot persist to disk |
| VPC interface endpoints for AWS APIs | **Built** | Secret and image traffic never leaves the VPC |
| Sandbox holds an OpenAI key and HTTPS egress | **Known risk** | See below |
| HMAC-signed inter-agent messages | **Designed** | Routing decisions cannot be forged |
| JIT STS credentials, 15-minute elevation | **Designed** | Privilege stops being ambient |
| GuardDuty, WAF, secret rotation | **Designed** | Account-layer detection |

### The known risk, stated plainly

The code sandbox currently calls the LLM itself. That means it holds `OPENAI_API_KEY` and needs
outbound HTTPS to reach the API.

Allowing egress only to `api.openai.com` looks like isolation and is not. It leaves an
encrypted, high-bandwidth, entirely trusted-looking channel open to a process whose whole
purpose is executing model-generated Python. Code that can reach that endpoint can send
anything it can read to it, including the key it used to get there.

Phase 1 narrowed this without closing it: the sandbox's *AWS* credentials are now worthless
(its task role has no permissions and a boundary that allows nothing), but its OpenAI key is not.

**The fix, not yet built:** move every LLM call into the orchestrator. The sandbox receives a
code string and returns a result — no model access, no credentials, no reason for egress at
all. A dumb executor is a safe executor.

This is documented here rather than quietly omitted because a security architecture that only
lists its wins is not an architecture, it is marketing.

---

## Verify it yourself

The claims above are checkable against the code in about two minutes — no AWS account needed.

**The secret split.** Compare the `secrets` blocks across the three task definitions. Each task
receives only what its trust class requires, and ECS injects nothing else:

| Task definition | Secrets granted |
|---|---|
| [`orchestrator.json`](task-definitions/orchestrator.json) | `OPENAI_API_KEY` |
| [`data-agents.json`](task-definitions/data-agents.json) | `OPENAI_API_KEY`, `TAVILY_API_KEY`, `ALPHAVANTAGE_API_KEY` |
| [`code-sandbox.json`](task-definitions/code-sandbox.json) | `OPENAI_API_KEY` — and nothing else |

The sandbox never receives the Tavily or Alpha Vantage keys, and that is enforced twice. They are
absent from its task definition — the only mechanism by which a Fargate container obtains them —
and even if someone added them, the sandbox's execution role is not allowed to read them, so the
task would fail to start. That second claim was tested on a live deployment: a sandbox task
definition requesting the Tavily key stopped with `AccessDeniedException` before its container
ran. The allowed secrets per trust class live in one place, `SECRET_MAP` in
[`iam_policies.py`](iam_policies.py), and `deploy.py` refuses to register a task definition that
asks for more.

**The distinct identities.** Each task definition declares a different `taskRoleArn` and a
different `executionRoleArn` (lines 8–9 of each file). One identity per task is the constraint
the whole architecture is built around.

**The IAM ceiling.** [`iam_policies.py`](iam_policies.py) is the whole IAM design as pure
functions: the trust policy, both permission boundaries (the task-role boundary allows only
`sts:GetCallerIdentity`), and each execution role's policy. Secret ARNs end in `-??????`, not `*`,
so `openai-api-key` cannot also match `openai-api-key-staging`. Run the tests — no AWS account
needed:

```bash
pip install -r requirements-deploy.txt
python -m pytest
```

Against a real deployment, `python deploy.py --verify-only` re-runs the read-only verification:
it checks every role's boundary, trust policy and policies, then asks the IAM policy simulator
about each allow and deny — including whether an `Allow *:*` policy would still be capped by
the boundary — and exits non-zero on any mismatch.

**The filesystem jail.** [`code-sandbox.json`](task-definitions/code-sandbox.json) sets
`readonlyRootFilesystem: true` with a `tmpfs` at `/tmp` mounted `noexec,nosuid`.

**The egress rules.** [`deploy.py`](deploy.py) revokes the default allow-all egress on the
sandbox security group (`revoke_all_egress`, line 679, called at line 729) before adding back
three narrow rules — and then re-reads the applied rules to verify they took effect (line 759).
The third of those rules is the documented risk: HTTPS to `0.0.0.0/0`, needed only because the
sandbox currently calls the LLM itself.

That last point is the honest test of this repository. The code does not hide the weakness the
README describes; you can read the rule that creates it.

Measured, not estimated — these are actual Cost Explorer figures for the deployment, which
ran in `ap-southeast-1` over four days in March 2026 with roughly 48 hours of task runtime.

| Date | ECS | NAT + EIP | ALB | VPC endpoints | Secrets | Total |
|---|---|---|---|---|---|---|
| Mar 13 | $2.41 | $1.43 | $0.61 | $0.82 | $0.04 | **$5.31** |
| Mar 14 | $1.97 | $1.02 | $0.40 | $0.63 | $0.04 | **$4.06** |
| Mar 15 | $0.37 | $0.18 | $0.10 | $0.35 | $0.04 | **$1.04** |
| Mar 16 | $0.06 | $0.12 | $0.03 | $0.01 | $0.04 | **$0.25** |

**Total: $10.66** to build and validate the whole thing.

The number that matters for planning is the run rate. Extrapolating a full day:

- **~$63/month in fixed infrastructure** — NAT Gateway, ALB, VPC endpoints, and secrets, billed
  by the hour whether or not anyone asks a question
- **~$71/month in Fargate** if all three tasks stay up continuously
- **~$134/month** total for an always-on deployment

Almost none of that is the agents thinking. It is the isolation — the NAT Gateway and the VPC
endpoints alone are ~$50/month, and they exist purely so private-subnet tasks can reach the
internet and AWS APIs without being on the internet.

That is the honest cost of this architecture, and it is why the *right* answer for a
low-traffic internal agent is often not this at all. The identity boundaries are worth paying
for when agents touch data that matters; a nightly batch job with one API key is not that.

Which is also why [`pause.py`](pause.py) exists. It tears down every hourly-billed resource and
leaves the free ones — VPC, IAM roles, secrets, ECR images — so redeploying costs minutes
rather than a rebuild.

Building the teardown script alongside the deploy script is the difference between a portfolio
project and a recurring charge. Full breakdown: [docs/cost-controls.md](docs/cost-controls.md).

---

## Why OpenAI and not Bedrock

A fair question for an AWS architecture, and the honest answer is that the application existed
before the infrastructure did — it was already running against OpenAI, and porting the model
layer would have changed the variable under test. The point of the exercise was the identity
boundary, not the model.

What matters is that **the isolation design is model-agnostic.** Every boundary above — task
roles, per-task secrets, network isolation, the read-only sandbox — is unchanged by which model
answers the question.

Moving to Bedrock is a contained change with a real security dividend:

1. Swap `ChatOpenAI` for `ChatBedrock` in the three services
2. Replace the `OPENAI_API_KEY` secret with `bedrock:InvokeModel` on each task role (and in the
   task-role permission boundary, which today deliberately allows nothing)
3. Add a Bedrock VPC interface endpoint

Step 2 is the interesting one: it **deletes the known risk above.** With Bedrock, model access
is an IAM permission rather than a bearer token, so there is no key in the sandbox to steal and
no egress to the public internet to allow. The sandbox reaches the model over a VPC endpoint or
not at all — and that is enforced by IAM, not by a security group rule that merely looks like
enforcement.

Put differently: the same design is meaningfully more secure on Bedrock, and the reason is
exactly the thesis of this repository — credentials you never hold cannot be exfiltrated.

---

## Running it

**Locally** — the original single-process version, no AWS required:

```bash
pip install -r requirements.txt
cp env.example .env          # add your API keys
python financial_multi_agent_app.py --query "What is the current stock price of Apple?"
```

**On AWS** — requires an AWS account, credentials, and Docker running:

```bash
pip install -r requirements-deploy.txt
cp deploy.env.example deploy.env    # add account ID, region, keys
python deploy.py                    # provisions everything, ~15 minutes
```

Then stop the billing when you are done:

```bash
python pause.py
```

`deploy.py` is idempotent — it skips infrastructure that already exists and brings IAM roles
and boundaries back in line with the code, so it is safe to re-run after a pause or a partial
failure. A re-run with nothing to change makes no IAM changes at all. To re-check the IAM
isolation of a running deployment without changing anything:

```bash
python deploy.py --verify-only
```

---

## Repository map

| Path | What it is |
|---|---|
| [`financial_multi_agent_app.py`](financial_multi_agent_app.py) | The original single-process version — the "before" |
| [`main.py`](main.py) | Task 1 — FastAPI + LangGraph supervisor, routes over HTTP |
| [`data_agents.py`](data_agents.py) | Task 2 — web search and financial agents |
| [`code_sandbox.py`](code_sandbox.py) | Task 3 — isolated Python execution |
| [`deploy.py`](deploy.py) | Full AWS provisioning, idempotent; `--verify-only` for an IAM check |
| [`iam_policies.py`](iam_policies.py) | The IAM design as pure functions — trust policies, boundaries, per-task secret map |
| [`iam_verify.py`](iam_verify.py) | Read-only IAM verification (structural checks + IAM policy simulator) |
| [`tests/`](tests/) | Unit tests for the IAM layer, run offline with `python -m pytest` |
| [`pause.py`](pause.py) | Teardown of hourly-billed resources |
| [`task-definitions/`](task-definitions/) | The three ECS task definitions — where identity is declared |
| [`docs/`](docs/) | Architecture options, threat model, status, cost, ECS primer |

---

## Status

Built and deployed. The infrastructure identity layer is running; the application guardrails
layer ([docs/threat-model.md](docs/threat-model.md)) is designed and specified but not
implemented. Phase 1 (identity foundation) is complete: one task role and one execution role
per task, permission boundaries on all six, trust policies limited to this account's ECS tasks,
and verification on every deploy. The sandbox egress risk described above remains open.

[docs/implementation-status.md](docs/implementation-status.md) is the authoritative inventory
and is kept honest deliberately.

---


Questions about the design decisions here are welcome — particularly the ones about what was
deliberately not built.
