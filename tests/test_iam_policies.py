"""Unit tests for iam_policies.py. No AWS access."""

import copy
import json
from urllib.parse import quote

import pytest

import iam_policies as p
from conftest import ACCOUNT, REGION, load_task_def


def actions_of(doc):
    out = []
    for st in doc["Statement"]:
        a = st.get("Action", [])
        out.extend([a] if isinstance(a, str) else a)
    return out


def resources_of(doc):
    out = []
    for st in doc["Statement"]:
        r = st.get("Resource", [])
        out.extend([r] if isinstance(r, str) else r)
    return out


# ── 1.2 constants and helpers ────────────────────────────────────────────────

def test_secret_map_matches_trust_classes():
    assert p.SECRET_MAP["orchestrator"] == (p.SECRET_OPENAI,)
    assert set(p.SECRET_MAP["data"]) == {p.SECRET_OPENAI, p.SECRET_TAVILY, p.SECRET_ALPHAVANTAGE}
    assert p.SECRET_MAP["sandbox"] == (p.SECRET_OPENAI,)


def test_role_names_are_distinct():
    names = list(p.TASK_ROLES.values()) + list(p.EXEC_ROLES.values())
    assert len(set(names)) == 6
    assert p.LEGACY_EXEC_ROLE not in names
    assert p.EXEC_ROLES == {
        "orchestrator": "ai-agent-orchestrator-exec",
        "data": "ai-agent-data-exec",
        "sandbox": "ai-agent-code-sandbox-exec",
    }


def test_secret_arn_uses_six_char_suffix():
    arn = p.secret_arn(p.SECRET_OPENAI, ACCOUNT, REGION)
    assert arn == f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/openai-api-key-??????"
    assert not arn.endswith("*")


# ── 1.3 trust policy ─────────────────────────────────────────────────────────

def test_trust_policy_restricts_principal_and_source():
    doc = p.trust_policy(ACCOUNT, REGION)
    (st,) = doc["Statement"]
    assert st["Effect"] == "Allow"
    assert st["Principal"] == {"Service": "ecs-tasks.amazonaws.com"}
    assert st["Action"] == "sts:AssumeRole"
    assert st["Condition"] == {
        "StringEquals": {"aws:SourceAccount": ACCOUNT},
        "ArnLike": {"aws:SourceArn": f"arn:aws:ecs:{REGION}:{ACCOUNT}:*"},
    }


def test_trust_policy_fallback_keeps_source_account_only():
    doc = p.trust_policy(ACCOUNT, REGION, include_source_arn=False)
    (st,) = doc["Statement"]
    assert st["Principal"] == {"Service": "ecs-tasks.amazonaws.com"}
    assert st["Condition"] == {"StringEquals": {"aws:SourceAccount": ACCOUNT}}


# ── 1.4 boundaries ───────────────────────────────────────────────────────────

def test_task_boundary_action_set():
    assert sorted(actions_of(p.task_boundary())) == ["sts:GetCallerIdentity"]


def test_exec_boundary_action_set():
    doc = p.exec_boundary(ACCOUNT, REGION)
    assert sorted(actions_of(doc)) == sorted([
        "ecr:GetAuthorizationToken",
        "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
        "logs:CreateLogStream", "logs:PutLogEvents",
        "secretsmanager:GetSecretValue",
    ])
    by_sid = {st["Sid"]: st for st in doc["Statement"]}
    assert by_sid["EcrPullAiAgents"]["Resource"] == f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/ai-agents"
    assert by_sid["LogsAiAgents"]["Resource"] == f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/ai-agents/*"
    assert by_sid["SecretsAiAgents"]["Resource"] == (
        f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/*")


@pytest.mark.parametrize("doc", [p.task_boundary(), p.exec_boundary(ACCOUNT, REGION)])
def test_boundaries_have_no_wildcard_action(doc):
    assert "*" not in actions_of(doc)
    assert all(not a.endswith(":*") for a in actions_of(doc))


# ── 1.5 per-task execution policies ──────────────────────────────────────────

def secret_resources(doc):
    return [r for r in resources_of(doc) if ":secretsmanager:" in r]


@pytest.mark.parametrize("task", ["sandbox", "orchestrator"])
def test_sandbox_and_orchestrator_get_no_data_secrets(task):
    res = " ".join(secret_resources(p.exec_policy(task, ACCOUNT, REGION)))
    assert "tavily" not in res
    assert "alphavantage" not in res
    assert secret_resources(p.exec_policy(task, ACCOUNT, REGION)) == [
        p.secret_arn(p.SECRET_OPENAI, ACCOUNT, REGION)]


def test_data_policy_lists_all_three_secrets():
    assert sorted(secret_resources(p.exec_policy("data", ACCOUNT, REGION))) == sorted(
        p.secret_arn(s, ACCOUNT, REGION) for s in p.ALL_SECRETS)


@pytest.mark.parametrize("task", p.TASKS)
def test_every_secret_arn_ends_in_suffix_pattern(task):
    for r in secret_resources(p.exec_policy(task, ACCOUNT, REGION)):
        assert r.endswith("-??????"), r


@pytest.mark.parametrize("task", p.TASKS)
def test_log_resource_names_only_own_group(task):
    doc = p.exec_policy(task, ACCOUNT, REGION)
    log_res = [r for r in resources_of(doc) if ":logs:" in r]
    assert log_res == [f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{p.LOG_GROUPS[task]}:*"]


@pytest.mark.parametrize("task", p.TASKS)
def test_exec_policy_within_exec_boundary_actions(task):
    assert set(actions_of(p.exec_policy(task, ACCOUNT, REGION))) <= set(
        actions_of(p.exec_boundary(ACCOUNT, REGION)))


def test_exec_policy_rejects_unknown_task():
    with pytest.raises(ValueError):
        p.exec_policy("web", ACCOUNT, REGION)


# ── 1.6 task-definition secret check ─────────────────────────────────────────

@pytest.mark.parametrize("task", p.TASKS)
def test_real_task_definitions_are_compliant(task):
    assert p.check_task_definition_secrets(load_task_def(task), task) == []


def test_sandbox_requesting_tavily_is_reported():
    td = load_task_def("sandbox")
    tavily = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/tavily-api-key"
    td["containerDefinitions"][0]["secrets"].append({"name": "TAVILY_API_KEY", "valueFrom": tavily})
    assert p.check_task_definition_secrets(td, "sandbox") == [tavily]


@pytest.mark.parametrize("value_from,ok", [
    ("/ai-agents/openai-api-key", True),
    (f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/openai-api-key-Ab12Cd", True),
    (f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/openai-api-key-Ab12Cd:key::", True),
    ("/ai-agents/openai-api-key-staging", False),
    (f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/openai-api-key-other-AbCdEf", False),
    (f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/ai-agents/openai-api-key", False),
])
def test_secret_reference_forms(value_from, ok):
    td = {"containerDefinitions": [{"secrets": [{"name": "X", "valueFrom": value_from}]}]}
    assert (p.check_task_definition_secrets(td, "sandbox") == []) is ok


# ── 1.7 distinct roles ───────────────────────────────────────────────────────

def real_task_defs():
    return {t: load_task_def(t) for t in p.TASKS}


def test_real_task_definitions_use_distinct_roles():
    assert p.check_distinct_roles(real_task_defs()) == []


def test_shared_task_role_fails():
    tds = real_task_defs()
    tds["sandbox"]["taskRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/ai-agent-data"
    errors = p.check_distinct_roles(tds)
    assert any("share the task role ai-agent-data" in e for e in errors), errors


def test_legacy_execution_role_fails():
    tds = real_task_defs()
    tds["orchestrator"]["executionRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/ecsTaskExecutionRole"
    errors = p.check_distinct_roles(tds)
    assert any("shared ecsTaskExecutionRole" in e for e in errors), errors


# ── 1.8 task boundary is minimal ─────────────────────────────────────────────

def test_task_boundary_is_minimal():
    doc = p.task_boundary()
    assert actions_of(doc) == ["sts:GetCallerIdentity"]
    for st in doc["Statement"]:
        assert "NotAction" not in st
        assert "NotResource" not in st
        assert st["Effect"] == "Allow"
    acts = actions_of(doc)
    assert "*" not in acts
    assert not any("*" in a for a in acts)


# ── document comparison (used by 2.2) ────────────────────────────────────────

def test_normalize_ignores_encoding_and_order():
    doc = p.exec_boundary(ACCOUNT, REGION)
    shuffled = copy.deepcopy(doc)
    shuffled["Statement"].reverse()
    for st in shuffled["Statement"]:
        if isinstance(st["Action"], list):
            st["Action"].reverse()
    encoded = quote(json.dumps({"Statement": shuffled["Statement"], "Version": "2012-10-17"}))
    assert p.policies_equal(doc, encoded)
    assert p.policies_equal(doc, json.dumps(shuffled))
    assert not p.policies_equal(doc, p.task_boundary())
