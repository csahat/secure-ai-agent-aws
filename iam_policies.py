"""
iam_policies.py: pure IAM policy builders and checks for the three ECS tasks.

Only data and pure functions; no AWS calls and no environment access, so it can be
imported and unit-tested without credentials. deploy.py uses it to converge IAM,
and iam_verify.py uses it to check what is deployed.

Trust classes (one task role and one execution role each):
    orchestrator  -> task role ai-agent-orchestrator, exec role ai-agent-orchestrator-exec
    data          -> task role ai-agent-data,         exec role ai-agent-data-exec
    sandbox       -> task role ai-agent-code-sandbox, exec role ai-agent-code-sandbox-exec
"""

import json
from urllib.parse import unquote

# ─────────────────────────────────────────────────────────────────────────────
# Names
# ─────────────────────────────────────────────────────────────────────────────

TASKS = ("orchestrator", "data", "sandbox")

TASK_ROLES = {
    "orchestrator": "ai-agent-orchestrator",
    "data":         "ai-agent-data",
    "sandbox":      "ai-agent-code-sandbox",
}

EXEC_ROLES = {
    "orchestrator": "ai-agent-orchestrator-exec",
    "data":         "ai-agent-data-exec",
    "sandbox":      "ai-agent-code-sandbox-exec",
}

# ECS task-definition family for each trust class
TASK_FAMILIES = {
    "orchestrator": "ai-agent-orchestrator",
    "data":         "ai-agent-data",
    "sandbox":      "ai-agent-code-sandbox",
}

LOG_GROUPS = {
    "orchestrator": "/ai-agents/orchestrator",
    "data":         "/ai-agents/data-agents",
    "sandbox":      "/ai-agents/code-sandbox",
}

ECR_REPO = "ai-agents"

TASK_BOUNDARY_NAME = "ai-agents-task-boundary"
EXEC_BOUNDARY_NAME = "ai-agents-exec-boundary"
EXEC_INLINE_POLICY = "exec-access"

# Shared execution role used before this change. Never deleted; only its
# secret grant is removed.
LEGACY_EXEC_ROLE = "ecsTaskExecutionRole"
LEGACY_SECRET_POLICY = "SecretsManagerRead"

# The execution roles' trust policy includes the aws:SourceArn condition
# (verified working on Fargate). If ECS ever stops sending aws:SourceArn when it
# assumes execution roles (tasks fail with an AssumeRole error), set this to
# False to fall back to the SourceAccount-only trust policy, and redeploy.
EXEC_TRUST_INCLUDE_SOURCE_ARN = True

# ─────────────────────────────────────────────────────────────────────────────
# Trust-class secret map
# ─────────────────────────────────────────────────────────────────────────────

SECRET_OPENAI = "/ai-agents/openai-api-key"
SECRET_TAVILY = "/ai-agents/tavily-api-key"
SECRET_ALPHAVANTAGE = "/ai-agents/alphavantage-api-key"

ALL_SECRETS = (SECRET_OPENAI, SECRET_TAVILY, SECRET_ALPHAVANTAGE)

# The only source of truth for which secrets each trust class may receive.
# Execution policies are generated from this map; task definitions are checked
# against it, never the other way round.
SECRET_MAP = {
    "orchestrator": (SECRET_OPENAI,),
    "data":         (SECRET_OPENAI, SECRET_TAVILY, SECRET_ALPHAVANTAGE),
    "sandbox":      (SECRET_OPENAI,),
}

# Actions every task role must be denied (checked with the IAM policy simulator).
DENIED_TASK_ROLE_ACTIONS = (
    "iam:CreateUser",
    "iam:AttachRolePolicy",
    "iam:PassRole",
    "secretsmanager:GetSecretValue",
    "secretsmanager:ListSecrets",
    "s3:ListAllMyBuckets",
    "s3:GetObject",
    "ec2:DescribeInstances",
    "ec2:RunInstances",
    "ecs:ListClusters",
    "ecs:RunTask",
    "sts:AssumeRole",
)

ECR_PULL_ACTIONS = (
    "ecr:BatchCheckLayerAvailability",
    "ecr:BatchGetImage",
    "ecr:GetDownloadUrlForLayer",
)

LOG_WRITE_ACTIONS = (
    "logs:CreateLogStream",
    "logs:PutLogEvents",
)

# ─────────────────────────────────────────────────────────────────────────────
# ARN helpers
# ─────────────────────────────────────────────────────────────────────────────

def secret_arn(name: str, account: str, region: str) -> str:
    """ARN pattern matching exactly one secret.

    Secrets Manager appends '-' plus 6 random characters to every secret ARN.
    '-??????' matches only that suffix, so '/ai-agents/openai-api-key' does not
    also match '/ai-agents/openai-api-key-staging'.
    """
    return f"arn:aws:secretsmanager:{region}:{account}:secret:{name}-??????"


def role_arn(role_name: str, account: str) -> str:
    return f"arn:aws:iam::{account}:role/{role_name}"


def policy_arn(policy_name: str, account: str) -> str:
    return f"arn:aws:iam::{account}:policy/{policy_name}"


def ecr_repo_arn(account: str, region: str, repo: str = ECR_REPO) -> str:
    return f"arn:aws:ecr:{region}:{account}:repository/{repo}"


def log_group_arn(group: str, account: str, region: str) -> str:
    """ARN pattern covering a log group and all its streams."""
    return f"arn:aws:logs:{region}:{account}:log-group:{group}:*"


# ─────────────────────────────────────────────────────────────────────────────
# Policy documents
# ─────────────────────────────────────────────────────────────────────────────

def trust_policy(account: str, region: str, include_source_arn: bool = True) -> dict:
    """Trust policy for all six roles: only this account's ECS tasks may assume.

    include_source_arn=False is the design's fallback (SourceAccount only).
    """
    condition = {"StringEquals": {"aws:SourceAccount": account}}
    if include_source_arn:
        condition["ArnLike"] = {"aws:SourceArn": f"arn:aws:ecs:{region}:{account}:*"}
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": condition,
        }],
    }


def task_trust_policy(account: str, region: str) -> dict:
    return trust_policy(account, region, include_source_arn=True)


def exec_trust_policy(account: str, region: str) -> dict:
    return trust_policy(account, region, include_source_arn=EXEC_TRUST_INCLUDE_SOURCE_ARN)


def task_boundary() -> dict:
    """Permissions boundary for task roles: allows nothing of consequence.

    sts:GetCallerIdentity is there only so the boundary is a valid, non-empty
    policy; AWS allows that call without any permission anyway.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OnlyIdentityCheck",
            "Effect": "Allow",
            "Action": ["sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    }


def exec_boundary(account: str, region: str) -> dict:
    """Permissions boundary for execution roles: the most any of them may ever do."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EcrAuthToken",
                "Effect": "Allow",
                "Action": ["ecr:GetAuthorizationToken"],
                "Resource": "*",
            },
            {
                "Sid": "EcrPullAiAgents",
                "Effect": "Allow",
                "Action": list(ECR_PULL_ACTIONS),
                "Resource": ecr_repo_arn(account, region),
            },
            {
                "Sid": "LogsAiAgents",
                "Effect": "Allow",
                "Action": list(LOG_WRITE_ACTIONS),
                "Resource": f"arn:aws:logs:{region}:{account}:log-group:/ai-agents/*",
            },
            {
                "Sid": "SecretsAiAgents",
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue"],
                "Resource": f"arn:aws:secretsmanager:{region}:{account}:secret:/ai-agents/*",
            },
        ],
    }


def exec_policy(task: str, account: str, region: str) -> dict:
    """Inline 'exec-access' policy for one task's execution role."""
    if task not in SECRET_MAP:
        raise ValueError(f"Unknown task {task!r}; expected one of {TASKS}")
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EcrAuthToken",
                "Effect": "Allow",
                "Action": ["ecr:GetAuthorizationToken"],
                "Resource": "*",
            },
            {
                "Sid": "EcrPullAiAgents",
                "Effect": "Allow",
                "Action": list(ECR_PULL_ACTIONS),
                "Resource": ecr_repo_arn(account, region),
            },
            {
                "Sid": "OwnLogGroup",
                "Effect": "Allow",
                "Action": list(LOG_WRITE_ACTIONS),
                "Resource": log_group_arn(LOG_GROUPS[task], account, region),
            },
            {
                "Sid": "OwnSecrets",
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue"],
                "Resource": [secret_arn(s, account, region) for s in SECRET_MAP[task]],
            },
        ],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Document comparison
# ─────────────────────────────────────────────────────────────────────────────

def _canonical(value):
    if isinstance(value, dict):
        return {k: _canonical(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        items = [_canonical(v) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    return value


def normalize_policy(document) -> dict:
    """Parse a policy document into a canonical dict for comparison.

    Accepts a dict, a JSON string, or the URL-encoded JSON string IAM returns.
    Key order and list order are ignored.
    """
    if isinstance(document, (bytes, bytearray)):
        document = document.decode()
    if isinstance(document, str):
        text = document.strip()
        if not text.startswith("{"):
            text = unquote(text)
        document = json.loads(text)
    return _canonical(document)


def policies_equal(a, b) -> bool:
    return normalize_policy(a) == normalize_policy(b)


# ─────────────────────────────────────────────────────────────────────────────
# Task-definition checks
# ─────────────────────────────────────────────────────────────────────────────

def task_for_family(family: str) -> str | None:
    for task, fam in TASK_FAMILIES.items():
        if fam == family:
            return task
    return None


def secret_name_from_value_from(value_from: str) -> str | None:
    """Return the Secrets Manager secret name a task-definition valueFrom refers to.

    Handles a plain name, a partial ARN and a full ARN (with the 6-character
    suffix and optional ':json-key:stage:version' parts). Returns None for
    anything that isn't a Secrets Manager reference (e.g. SSM parameters).
    """
    if value_from.startswith("arn:"):
        parts = value_from.split(":")
        if len(parts) < 7 or parts[2] != "secretsmanager" or parts[5] != "secret":
            return None
        return parts[6]
    return value_from


def _matches_secret(name: str, allowed: str) -> bool:
    if name == allowed:
        return True
    # Full ARN form: allowed name + '-' + 6 random characters
    return (
        len(name) == len(allowed) + 7
        and name.startswith(allowed + "-")
    )


def check_task_definition_secrets(task_def: dict, task: str) -> list[str]:
    """Return every secret reference in task_def not allowed for this trust class."""
    allowed = SECRET_MAP.get(task, ())
    disallowed = []
    for container in task_def.get("containerDefinitions", []):
        for secret in container.get("secrets", []):
            value_from = secret.get("valueFrom", "")
            name = secret_name_from_value_from(value_from)
            if name is None or not any(_matches_secret(name, a) for a in allowed):
                disallowed.append(value_from)
    return disallowed


def _role_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if arn else ""


def check_distinct_roles(task_defs: dict) -> list[str]:
    """Check that each trust class runs under its own task and execution role.

    task_defs maps trust class -> task-definition dict. Returns a list of
    error messages; empty means compliant.
    """
    errors = []
    for kind, key, expected in (
        ("task role", "taskRoleArn", TASK_ROLES),
        ("execution role", "executionRoleArn", EXEC_ROLES),
    ):
        seen = {}
        for task, td in task_defs.items():
            role = _role_name(td.get(key, ""))
            if not role:
                errors.append(f"{task}: no {kind} ({key}) set")
                continue
            if role == LEGACY_EXEC_ROLE:
                errors.append(f"{task}: {kind} is the shared {LEGACY_EXEC_ROLE}")
            elif task in expected and role != expected[task]:
                errors.append(f"{task}: {kind} is {role}, expected {expected[task]}")
            if role in seen:
                errors.append(f"{task} and {seen[role]} share the {kind} {role}")
            else:
                seen[role] = task
    return errors
