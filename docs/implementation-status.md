# Implementation status

An honest inventory of what is actually built versus what is designed. Every row is marked
**Done**, **Partial**, **Missing**, or **Not implemented** — no aspirational entries.

This exists because "we built a secure agent platform" is not a falsifiable claim. The
table below is. If you are evaluating this repository, read this document before the
architecture ones: it tells you which of those designs is running and which is still paper.

The design was structured as four phases:

1. Identity foundation (IAM, secrets, ECS, logging)
2. Zero-trust messaging (signed inter-agent calls, CodeAgent output gate)
3. JIT and ephemeral credentials (STS AssumeRole, Lambda PDP, DynamoDB policy store)
4. Hardening and monitoring (GuardDuty, WAF, rotation, alarms)

---

## Phase 1 — Identity Foundation: MOSTLY DONE (with 2 gaps)

`deploy.py` provisions the following.

| Component | Status | Detail |
|---|---|---|
| 3 IAM Task Roles | Done | `ai-agent-orchestrator`, `ai-agent-data`, `ai-agent-code-sandbox` |
| Secrets Manager | Done | All 3 secrets at `/ai-agents/*` (`openai-api-key`, `tavily-api-key`, `alphavantage-api-key`) |
| CloudWatch Log Groups | Done | `/ai-agents/orchestrator`, `/ai-agents/data-agents`, `/ai-agents/code-sandbox` |
| VPC + private subnets | Done | 2 public + 2 private subnets across 2 AZs |
| NAT Gateway | Done | Fixed egress IP |
| Per-task Security Groups | Done | ALB → Orchestrator → Data/Sandbox, each locked down |
| CodeAgent network isolation | Partial | Egress to `0.0.0.0/0:443` exists (required for OpenAI — documented as a known risk in [threat-model.md](threat-model.md)) |
| VPC Endpoints | Done | Secrets Manager, ECR API, ECR DKR, CloudWatch Logs, S3 Gateway |
| Permission Boundaries | Missing | IAM roles have no boundary policy — no hard ceiling on privilege escalation |
| Resource-scoped task role policies | Missing | The 3 task roles exist but carry no policies. The execution role handles secret reading; the task roles themselves are not scoped individually |

---

## Phase 2 — Zero-Trust Messaging: NOT STARTED

| Component | Status |
|---|---|
| HMAC signing of Supervisor routing decisions | Not implemented |
| Signature verification in agent nodes | Not implemented |
| CodeAgent output validation gate | Not implemented |

Messages currently pass between tasks as plain unsigned JSON over HTTP (`main.py` → `data_agents.py` / `code_sandbox.py`).

---

## Phase 3 — JIT & Ephemeral Credentials: NOT STARTED

| Component | Status |
|---|---|
| STS AssumeRole at runtime (per-operation scoped credentials) | Not implemented |
| Lambda Authorizer / Policy Decision Point | Not implemented |
| DynamoDB policy store | Not implemented |
| 15-minute session caps on elevated roles | Not implemented |

---

## Phase 4 — Hardening & Monitoring: NOT STARTED

| Component | Status |
|---|---|
| Basic CloudWatch Logs (log groups exist) | Done (from Phase 1) |
| GuardDuty | Not implemented |
| Security Hub | Not implemented |
| CloudWatch Alarms (anomalous role assumptions) | Not implemented |
| AWS WAF on ALB / API Gateway | Not implemented |
| Secrets Manager rotation Lambda | Not implemented |

---

## Most Pressing Open Risk

The most important outstanding issue — already documented in [threat-model.md](threat-model.md) — is the CodeAgent sandbox. It currently:

1. Holds a live `OPENAI_API_KEY` (injected by the ECS task definition)
2. Has outbound internet access on port 443 to `0.0.0.0/0`
3. Executes AI-generated Python code via `PythonREPLTool`

This combination means generated code can exfiltrate the API key back through the allowed OpenAI channel. Allowing the sandbox to call `api.openai.com` turns the security group into theater: the internet is "blocked," but a high-bandwidth, encrypted, trusted-looking channel remains.

**Architectural fix:** move LLM calls out of `code_sandbox.py` entirely. The orchestrator (Task 1) calls the LLM and sends only the final code string to the sandbox for execution. The sandbox becomes a dumb executor with no credentials and no reason to have internet access.

---

## Summary

The implementation covers roughly **Phase 1 of 4**, with two gaps even within Phase 1 (no permission boundaries, no per-agent resource-scoped task role policies), and a critical open security risk in the CodeAgent that predates the Phase 2–4 work.

Phases 2, 3, and 4 have not been started.

| Phase | Name | Status |
|---|---|---|
| 1 | Identity foundation | Mostly done (2 gaps + known CodeAgent egress risk) |
| 2 | Zero-trust messaging | Not started |
| 3 | JIT and ephemeral credentials | Not started |
| 4 | Hardening and monitoring | Not started (log groups only) |
