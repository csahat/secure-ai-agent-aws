"""Unit tests for the IAM parts of deploy.py and iam_verify.py.

All AWS clients are in-memory fakes (tests/fake_aws.py); nothing reaches AWS.
"""

import fnmatch
import json
import shutil
from urllib.parse import quote

import pytest

import deploy
import iam_policies as pol
import iam_verify
from conftest import ACCOUNT, REGION, ROOT
from fake_aws import FakeECS, FakeIAM, FakeSecretsManager

OLD_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
OLD_SECRET_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                   "Resource": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/*"}],
}
EXEC_MANAGED = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    sleeps = []
    monkeypatch.setattr(deploy.time, "sleep", lambda s: sleeps.append(s))
    return sleeps


# ── a tiny IAM evaluator for the fake simulator ──────────────────────────────

def _as_list(v):
    return [v] if isinstance(v, str) else list(v)


def _allows(doc, action, resource):
    doc = pol.normalize_policy(doc)
    for st in doc["Statement"]:
        if st["Effect"] != "Allow":
            continue
        if any(fnmatch.fnmatchcase(action.lower(), a.lower()) for a in _as_list(st["Action"])) and \
           any(fnmatch.fnmatchcase(resource, r) for r in _as_list(st["Resource"])):
            return True
    return False


def evaluator(iam: FakeIAM):
    """Allowed iff an identity policy allows AND the boundary (if any) allows."""
    def simulate(kw):
        role = iam.roles[kw["PolicySourceArn"].rsplit("/", 1)[-1]]
        action, resource = kw["ActionNames"][0], kw["ResourceArns"][0]
        identity = list(role["inline"].values())
        identity += [iam.policies[a]["versions"][-1]["doc"] for a in role["attached"] if a in iam.policies]
        identity += [json.loads(d) for d in kw.get("PolicyInputList", [])]
        if not any(_allows(d, action, resource) for d in identity):
            return "implicitDeny"
        if role["boundary"]:
            p = iam.policies[role["boundary"]]
            bdoc = next(v["doc"] for v in p["versions"] if v["default"])
            if not _allows(bdoc, action, resource):
                return "implicitDeny"
        return "allowed"
    return simulate


def converged_iam():
    iam = FakeIAM(ACCOUNT)
    iam.add_role(pol.LEGACY_EXEC_ROLE, OLD_TRUST, attached=[EXEC_MANAGED])
    deploy.create_iam_roles(iam)
    iam.simulate = evaluator(iam)
    iam.calls.clear()
    return iam


def secrets():
    return FakeSecretsManager(ACCOUNT, REGION, names=pol.ALL_SECRETS)


def names(calls, method):
    return [kw for m, kw in calls if m == method]


# ── 2.1 / 2.3 convergence ────────────────────────────────────────────────────

def test_fresh_account_creates_everything(no_sleep):
    iam = FakeIAM(ACCOUNT)
    arns = deploy.create_iam_roles(iam)

    assert sorted(kw["PolicyName"] for kw in names(iam.calls, "create_policy")) == [
        pol.EXEC_BOUNDARY_NAME, pol.TASK_BOUNDARY_NAME]
    created = {kw["RoleName"]: kw for kw in names(iam.calls, "create_role")}
    assert set(created) == set(pol.TASK_ROLES.values()) | set(pol.EXEC_ROLES.values())
    for task in pol.TASKS:
        assert created[pol.TASK_ROLES[task]]["PermissionsBoundary"].endswith(pol.TASK_BOUNDARY_NAME)
        assert created[pol.EXEC_ROLES[task]]["PermissionsBoundary"].endswith(pol.EXEC_BOUNDARY_NAME)
        assert iam.roles[pol.TASK_ROLES[task]]["inline"] == {}
        assert pol.policies_equal(iam.roles[pol.EXEC_ROLES[task]]["inline"][pol.EXEC_INLINE_POLICY],
                                  pol.exec_policy(task, ACCOUNT, REGION))
        assert pol.policies_equal(iam.roles[pol.TASK_ROLES[task]]["trust"],
                                  pol.trust_policy(ACCOUNT, REGION))
    assert not any(kw.get("RoleName") == pol.LEGACY_EXEC_ROLE for _, kw in iam.calls)
    assert not names(iam.calls, "attach_role_policy")
    assert no_sleep == [deploy.IAM_ROLE_PROPAGATION_SECONDS]
    assert set(arns["exec"]) == set(pol.TASKS)


def test_preexisting_roles_are_converged_not_skipped(no_sleep):
    iam = FakeIAM(ACCOUNT)
    for role in pol.TASK_ROLES.values():
        iam.add_role(role, OLD_TRUST)                     # no boundary, unrestricted trust
    iam.add_role(pol.LEGACY_EXEC_ROLE, OLD_TRUST,
                 inline={pol.LEGACY_SECRET_POLICY: OLD_SECRET_POLICY}, attached=[EXEC_MANAGED])

    deploy.create_iam_roles(iam)

    assert sorted(kw["RoleName"] for kw in names(iam.calls, "update_assume_role_policy")) == sorted(
        pol.TASK_ROLES.values())
    assert sorted(kw["RoleName"] for kw in names(iam.calls, "put_role_permissions_boundary")) == sorted(
        pol.TASK_ROLES.values())
    for role in pol.TASK_ROLES.values():
        assert iam.roles[role]["boundary"].endswith(pol.TASK_BOUNDARY_NAME)
        assert pol.policies_equal(iam.roles[role]["trust"], pol.trust_policy(ACCOUNT, REGION))
    # The legacy role is untouched during the IAM step
    assert not any(kw.get("RoleName") == pol.LEGACY_EXEC_ROLE for _, kw in iam.calls)
    assert pol.LEGACY_SECRET_POLICY in iam.roles[pol.LEGACY_EXEC_ROLE]["inline"]


def test_second_run_changes_nothing(no_sleep):
    iam = FakeIAM(ACCOUNT)
    deploy.create_iam_roles(iam)
    iam.calls.clear()
    no_sleep.clear()

    deploy.create_iam_roles(iam)

    assert iam.mutating_calls() == []
    assert no_sleep == []


# ── 2.2 managed-policy versions ──────────────────────────────────────────────

def v(vid, default, minute):
    import datetime
    return {"VersionId": vid, "IsDefaultVersion": default,
            "CreateDate": datetime.datetime(2026, 1, 1, 0, minute)}


def test_version_to_prune_decision():
    assert deploy.version_to_prune([v("v1", False, 1), v("v2", True, 2)]) is None
    five = [v("v3", False, 3), v("v1", True, 1), v("v2", False, 2), v("v4", False, 4), v("v5", False, 5)]
    assert deploy.version_to_prune(five) == "v2"          # oldest non-default; v1 is default


def test_changed_document_at_limit_prunes_then_adds_version():
    iam = FakeIAM(ACCOUNT)
    arn = iam.add_policy(pol.EXEC_BOUNDARY_NAME, [{"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::b{i}/*"}]} for i in range(5)])

    deploy.ensure_managed_policy(iam, pol.EXEC_BOUNDARY_NAME, pol.exec_boundary(ACCOUNT, REGION), ACCOUNT)

    assert names(iam.calls, "delete_policy_version") == [{"PolicyArn": arn, "VersionId": "v1"}]
    assert names(iam.calls, "create_policy_version")[0]["SetAsDefault"] is True
    versions = iam.policies[arn]["versions"]
    assert len(versions) == 5
    assert pol.policies_equal(next(x["doc"] for x in versions if x["default"]),
                              pol.exec_boundary(ACCOUNT, REGION))


def test_encoded_reordered_document_counts_as_unchanged():
    iam = FakeIAM(ACCOUNT)
    doc = pol.exec_boundary(ACCOUNT, REGION)
    reordered = {"Statement": list(reversed(doc["Statement"])), "Version": doc["Version"]}
    iam.add_policy(pol.EXEC_BOUNDARY_NAME, [quote(json.dumps(reordered))])   # as IAM returns it

    deploy.ensure_managed_policy(iam, pol.EXEC_BOUNDARY_NAME, doc, ACCOUNT)

    assert iam.mutating_calls() == []


# ── 2.4 AccessDenied handling ────────────────────────────────────────────────

def test_access_denied_prints_permissions_and_exits(capsys):
    iam = FakeIAM(ACCOUNT)
    iam.deny_actions = {"create_role"}
    with pytest.raises(SystemExit) as exc:
        deploy.run_iam_step(deploy.create_iam_roles, iam)
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "not authorized to perform: iam:CreateRole" in out
    for perm in ("iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:CreatePolicyVersion",
                 "iam:SimulatePrincipalPolicy", "iam:PassRole"):
        assert perm in out


# ── 3.2 pre-registration check ───────────────────────────────────────────────

def copy_task_defs(tmp_path):
    files = []
    for name in ("orchestrator.json", "data-agents.json", "code-sandbox.json"):
        dst = tmp_path / name
        shutil.copy(ROOT / "task-definitions" / name, dst)
        files.append(dst)
    return files


def test_real_task_definitions_register_with_own_exec_roles():
    ecs = FakeECS()
    deploy.register_task_definitions(ecs, [ROOT / "task-definitions" / n for n in
                                           ("orchestrator.json", "data-agents.json", "code-sandbox.json")])
    registered = {kw["family"]: kw["executionRoleArn"].rsplit("/", 1)[-1] for _, kw in ecs.calls}
    assert registered == {pol.TASK_FAMILIES[t]: pol.EXEC_ROLES[t] for t in pol.TASKS}


def test_sandbox_requesting_tavily_is_refused(tmp_path, capsys):
    files = copy_task_defs(tmp_path)
    sandbox = json.loads(files[2].read_text())
    sandbox["containerDefinitions"][0]["secrets"].append({
        "name": "TAVILY_API_KEY",
        "valueFrom": "arn:aws:secretsmanager:REGION:ACCOUNT_ID:secret:/ai-agents/tavily-api-key"})
    files[2].write_text(json.dumps(sandbox))
    ecs = FakeECS()

    with pytest.raises(SystemExit) as exc:
        deploy.register_task_definitions(ecs, files)

    assert exc.value.code == 1
    assert ecs.calls == []                                  # nothing registered
    out = capsys.readouterr().out
    assert "ai-agent-code-sandbox (sandbox)" in out and "tavily-api-key" in out


def test_shared_role_is_refused(tmp_path, capsys):
    files = copy_task_defs(tmp_path)
    sandbox = json.loads(files[2].read_text())
    sandbox["executionRoleArn"] = "arn:aws:iam::ACCOUNT_ID:role/ai-agent-data-exec"
    files[2].write_text(json.dumps(sandbox))
    ecs = FakeECS()
    with pytest.raises(SystemExit):
        deploy.register_task_definitions(ecs, files)
    assert ecs.calls == []
    assert "share the execution role ai-agent-data-exec" in capsys.readouterr().out


# ── 4.1 legacy grant removal ─────────────────────────────────────────────────

def test_legacy_grant_removed_role_kept():
    iam = FakeIAM(ACCOUNT)
    iam.add_role(pol.LEGACY_EXEC_ROLE, OLD_TRUST,
                 inline={pol.LEGACY_SECRET_POLICY: OLD_SECRET_POLICY, "Other": OLD_SECRET_POLICY},
                 attached=[EXEC_MANAGED])
    deploy.remove_legacy_exec_grant(iam)
    role = iam.roles[pol.LEGACY_EXEC_ROLE]
    assert set(role["inline"]) == {"Other"}
    assert role["attached"] == [EXEC_MANAGED]
    assert [m for m, _ in iam.mutating_calls()] == ["delete_role_policy"]


@pytest.mark.parametrize("role_exists", [True, False])
def test_legacy_grant_already_absent_is_success(role_exists):
    iam = FakeIAM(ACCOUNT)
    if role_exists:
        iam.add_role(pol.LEGACY_EXEC_ROLE, OLD_TRUST, attached=[EXEC_MANAGED])
    deploy.remove_legacy_exec_grant(iam)                    # must not raise


def test_main_removes_legacy_grant_after_services_are_stable():
    import inspect
    src = inspect.getsource(deploy.main)
    assert src.index("wait_for_services(") < src.index("remove_legacy_exec_grant") < src.index("verify_iam(")


# ── 4.2 structural verification ──────────────────────────────────────────────

def test_structure_passes_when_converged():
    iam = converged_iam()
    deploy.remove_legacy_exec_grant(iam)
    results = iam_verify.verify_structure(iam, ACCOUNT, REGION)
    assert [r for r in results if not r.passed] == []


def test_structure_reports_extra_attached_policy_without_detaching():
    iam = converged_iam()
    extra = "arn:aws:iam::aws:policy/AdministratorAccess"
    iam.roles["ai-agent-data"]["attached"].append(extra)

    failed = [r for r in iam_verify.verify_structure(iam, ACCOUNT, REGION) if not r.passed]

    assert any("ai-agent-data" in r.label and "AdministratorAccess" in r.detail for r in failed), failed
    assert extra in iam.roles["ai-agent-data"]["attached"]
    assert iam.mutating_calls() == []


def test_structure_reports_legacy_grant_and_widened_boundary():
    iam = converged_iam()
    iam.roles[pol.LEGACY_EXEC_ROLE]["inline"][pol.LEGACY_SECRET_POLICY] = OLD_SECRET_POLICY
    arn = pol.policy_arn(pol.TASK_BOUNDARY_NAME, ACCOUNT)
    iam.policies[arn]["versions"][-1]["doc"] = iam_verify.ALLOW_ALL
    failed = [r.label for r in iam_verify.verify_structure(iam, ACCOUNT, REGION) if not r.passed]
    assert any(pol.LEGACY_SECRET_POLICY in label for label in failed)
    assert any(pol.TASK_BOUNDARY_NAME in label for label in failed)


def test_structure_reports_unrestricted_trust():
    iam = converged_iam()
    iam.roles["ai-agent-code-sandbox"]["trust"] = OLD_TRUST
    failed = [r.label for r in iam_verify.verify_structure(iam, ACCOUNT, REGION) if not r.passed]
    assert any("ai-agent-code-sandbox: trust policy" in label for label in failed)


# ── 4.3 behavioural verification ─────────────────────────────────────────────

def test_behaviour_passes_with_generated_policies():
    iam = converged_iam()
    results = iam_verify.verify_behaviour(iam, secrets(), ACCOUNT, REGION)
    assert [r for r in results if not r.passed] == []
    labels = " ".join(r.label for r in results)
    # The matrix covers every check group: denied actions, over-broad policies, secrets, logs, ECR, legacy role
    for needle in ("Allow *:*", "Allow s3:*", "lookalike", "iam:CreateUser", "sts:AssumeRole",
                   "/ai-agents/data-agents:log-stream", pol.LEGACY_EXEC_ROLE):
        assert needle in labels


def test_behaviour_case_counts():
    arns = {s: f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{s}-Ab12Cd" for s in pol.ALL_SECRETS}
    cases = iam_verify.behaviour_cases(ACCOUNT, REGION, arns, legacy_role_exists=True)
    allowed = [c for c in cases if c.expect_allowed]
    # own secrets: 1 + 3 + 1, own log group: 2 per role, ECR: 4 per role
    assert len(allowed) == 5 + 3 * 2 + 3 * 4


def test_unexpected_allow_fails_with_role_action_resource(capsys):
    iam = converged_iam()
    real = iam.simulate

    def leaky(kw):
        if kw["PolicySourceArn"].endswith("/ai-agent-code-sandbox-exec") and "tavily" in kw["ResourceArns"][0]:
            return "allowed"
        return real(kw)
    iam.simulate = leaky

    passed = iam_verify.run_verification(iam, secrets(), ACCOUNT, REGION)

    assert passed is False
    fails = [line for line in capsys.readouterr().out.splitlines() if line.strip().startswith("FAIL")]
    assert len(fails) == 1
    assert "ai-agent-code-sandbox-exec" in fails[0]
    assert "secretsmanager:GetSecretValue" in fails[0]
    assert "tavily-api-key" in fails[0]


def test_drift_within_boundary_is_caught():
    """The 5.6 live scenario, simulated: a drift-test policy on the sandbox exec role."""
    iam = converged_iam()
    deploy.remove_legacy_exec_grant(iam)
    iam.roles["ai-agent-code-sandbox-exec"]["inline"]["drift-test"] = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                       "Resource": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:/ai-agents/*"}]}
    iam.calls.clear()

    structural = [r for r in iam_verify.verify_structure(iam, ACCOUNT, REGION) if not r.passed]
    behavioural = [r for r in iam_verify.verify_behaviour(iam, secrets(), ACCOUNT, REGION) if not r.passed]

    assert any("drift-test" in r.detail for r in structural)
    leaked = {r.label.split()[2].rsplit(":", 1)[-1].rsplit("-", 1)[0] for r in behavioural}
    # /ai-agents/* also matches the lookalike secret, so that check fails too
    assert leaked == {"/ai-agents/tavily-api-key", "/ai-agents/alphavantage-api-key",
                      "/ai-agents/openai-api-key-other"}
    assert iam.mutating_calls() == []


# ── 4.4 --verify-only ────────────────────────────────────────────────────────

@pytest.mark.parametrize("drift", [False, True])
def test_verify_only_makes_no_changes(monkeypatch, drift):
    iam = converged_iam()
    deploy.remove_legacy_exec_grant(iam)
    if drift:
        iam.roles["ai-agent-code-sandbox-exec"]["inline"]["drift-test"] = OLD_SECRET_POLICY
    iam.calls.clear()
    monkeypatch.setattr(deploy, "get_clients", lambda: {"iam": iam, "sm": secrets()})
    monkeypatch.setattr(deploy, "validate_env", lambda: pytest.fail("validate_env must not run"))
    monkeypatch.setattr(deploy, "check_docker_running", lambda: pytest.fail("Docker must not be used"))

    with pytest.raises(SystemExit) as exc:
        deploy.main(["--verify-only"])

    assert exc.value.code == (1 if drift else 0)
    assert iam.mutating_calls() == []
    assert names(iam.calls, "simulate_principal_policy")
