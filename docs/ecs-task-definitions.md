# ECS task definitions, explained

A primer on what an ECS task definition is and why it is the control point for agent
identity. Written for a reader who knows containers but not ECS specifically.

If you already know ECS, skip to [Why it matters for security](#why-it-matters-for-security)
at the end — that is the part specific to this system.

---

An ECS Task Definition is a **blueprint** that tells AWS how to run your container(s). Think of it like a `docker-compose.yml` but for AWS — it describes everything needed to launch one or more containers as a unit.

---

## What It Defines

```
Task Definition
├── Container Image(s)     ← which Docker image(s) to pull (from ECR)
├── CPU & Memory           ← e.g. 1 vCPU, 2 GB RAM
├── IAM Task Role          ← which AWS permissions the container gets
├── IAM Execution Role     ← permissions for ECS itself (pull image, write logs, fetch secrets)
├── Network Mode           ← awsvpc (required for Fargate)
├── Port Mappings          ← which ports to expose
├── Environment Variables  ← static config (NOT secrets)
├── Secrets                ← references to Secrets Manager (injected at startup)
├── Log Configuration      ← which CloudWatch log group to write to
└── Health Check           ← command ECS runs to verify the container is alive
```

---

## Applied to this system

The [Option B](architecture-options.md) layout uses **three task definitions**, one per trust class. The live versions are in [`task-definitions/`](../task-definitions/):

```
task-def: orchestrator
  image: 123456.dkr.ecr.us-east-1.amazonaws.com/ai-agent-orchestrator:latest
  cpu: 1024 (1 vCPU)
  memory: 2048 MB
  task_role: arn:aws:iam::ACCOUNT:role/ai-agent-orchestrator        ← no permissions (boundary-capped)
  execution_role: arn:aws:iam::ACCOUNT:role/ai-agent-orchestrator-exec  ← OpenAI secret only
  secrets:
    - OPENAI_API_KEY   → /ai-agents/openai-api-key
  log_group: /ai-agents/orchestrator

task-def: data-agents
  image: 123456.dkr.ecr.us-east-1.amazonaws.com/ai-agent-data:latest
  cpu: 512
  memory: 1024 MB
  task_role: arn:aws:iam::ACCOUNT:role/ai-agent-data        ← no permissions (boundary-capped)
  execution_role: arn:aws:iam::ACCOUNT:role/ai-agent-data-exec  ← OpenAI, Tavily, Alpha Vantage secrets
  secrets:
    - OPENAI_API_KEY      → /ai-agents/openai-api-key
    - TAVILY_API_KEY      → /ai-agents/tavily-api-key
    - ALPHAVANTAGE_API_KEY → /ai-agents/alphavantage-api-key
  log_group: /ai-agents/data-agents

task-def: code-sandbox
  image: 123456.dkr.ecr.us-east-1.amazonaws.com/ai-agent-code:latest
  cpu: 512
  memory: 1024 MB
  task_role: arn:aws:iam::ACCOUNT:role/ai-agent-code-sandbox  ← no permissions (boundary-capped)
  execution_role: arn:aws:iam::ACCOUNT:role/ai-agent-code-sandbox-exec  ← OpenAI secret only
  secrets:
    - OPENAI_API_KEY   → /ai-agents/openai-api-key
  log_group: /ai-agents/code-sandbox
  readonly_root_filesystem: true
```

---

## Task Definition vs. Running Task vs. Service

These three terms are often confused:

| Term | What it is | Analogy |
|---|---|---|
| **Task Definition** | The blueprint / template | A recipe |
| **Task** | One running instance of the blueprint | A meal cooked from that recipe |
| **Service** | ECS keeps N tasks of a definition alive, restarts on failure | A restaurant that always keeps N meals ready |

So in this deployment: three task definitions, each running as one ECS service (which in turn keeps 1 running Task alive at all times, restarting it if it crashes).

---

## Why it matters for security

The task definition is where the **IAM task role** is declared. This is the direct link between your container and its AWS identity — there is no other way a Fargate container can call AWS APIs. If the role isn't in the Task Definition, the container simply cannot access that AWS resource. This is what enforces the per-agent permission isolation described in [architecture-options.md](architecture-options.md).

Each task definition also names its **own execution role** (`ai-agent-orchestrator-exec`,
`ai-agent-data-exec`, `ai-agent-code-sandbox-exec`). ECS uses that role, not the task role, to
pull the image, write logs and fetch the secrets listed in the task definition at startup.
Each execution role can read only its own task's secrets and write only its own log group,
so a task definition edited to request another task's secret (for example, the sandbox asking
for the Tavily key) fails to start: IAM denies the secret fetch. No task uses the shared
`ecsTaskExecutionRole` any more. All six roles are capped by permissions boundaries and can be
assumed only by this account's ECS tasks. `python deploy.py --verify-only` checks all of this.
