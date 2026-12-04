"""
iam_verify.py: read-only verification of the deployed IAM setup.

Two kinds of check, run by `python deploy.py` after the services are stable and
on their own by `python deploy.py --verify-only`:

- Structural: each role's boundary, inline and attached policies, and trust
  policy match iam_policies.py; the boundaries' default versions match; the
  legacy ecsTaskExecutionRole no longer has its secret grant.
- Behavioural: the IAM policy simulator gives the expected allow/deny for every
  scenario in the specs, including "over-broad" policies that are only passed
  to the simulator (PolicyInputList), never attached.

Only Get/List/Describe/Simulate calls are made. Nothing is changed or detached.
"""

import json
from dataclasses import dataclass

from botocore.exceptions import ClientError

import iam_policies as pol

ALLOW_ALL = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
ALLOW_S3 = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
}
EXTRA_POLICIES = {"allow-all": ALLOW_ALL, "allow-s3": ALLOW_S3}


@dataclass
class Result:
    passed: bool
    label: str
    detail: str = ""


@dataclass
class Case:
    role: str
    action: str
    resource: str
    expect_allowed: bool
    extra: str | None = None     # key of EXTRA_POLICIES, passed via PolicyInputList
    note: str = ""


def _code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def lookalike_secret_arn(account: str, region: str) -> str:
    return f"arn:aws:secretsmanager:{region}:{account}:secret:/ai-agents/openai-api-key-other-AbCdEf"


def log_stream_arn(group: str, account: str, region: str) -> str:
    return f"arn:aws:logs:{region}:{account}:log-group:{group}:log-stream:ecs/verify"


# ─────────────────────────────────────────────────────────────────────────────
# Structural checks
# ─────────────────────────────────────────────────────────────────────────────

def _boundary_doc(iam, arn):
    policy = iam.get_policy(PolicyArn=arn)["Policy"]
    version = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])
    return version["PolicyVersion"]["Document"], policy["DefaultVersionId"]


def _check_role(iam, role, expect_trust, expect_boundary_arn, expect_inline: dict) -> list[Result]:
    results = []
    try:
        r = iam.get_role(RoleName=role)["Role"]
    except ClientError as e:
        if _code(e) == "NoSuchEntity":
            return [Result(False, f"{role}: role exists", "role not found")]
        raise

    boundary = r.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    results.append(Result(
        boundary == expect_boundary_arn,
        f"{role}: permissions boundary is {expect_boundary_arn.rsplit('/', 1)[-1]}",
        f"found {boundary or 'no boundary'}",
    ))

    trust_ok = pol.policies_equal(r["AssumeRolePolicyDocument"], expect_trust)
    results.append(Result(
        trust_ok,
        f"{role}: trust policy allows only ecs-tasks.amazonaws.com with source conditions",
        "" if trust_ok else f"found {json.dumps(pol.normalize_policy(r['AssumeRolePolicyDocument']))}",
    ))

    inline = set(iam.list_role_policies(RoleName=role, MaxItems=1000)["PolicyNames"])
    unexpected = sorted(inline - set(expect_inline))
    missing = sorted(set(expect_inline) - inline)
    results.append(Result(
        not unexpected and not missing,
        f"{role}: inline policies are exactly {sorted(expect_inline) or 'none'}",
        "; ".join(filter(None, [
            f"unexpected inline policy {', '.join(unexpected)} (not removed)" if unexpected else "",
            f"missing inline policy {', '.join(missing)}" if missing else "",
        ])),
    ))
    for name, doc in expect_inline.items():
        if name in inline:
            current = iam.get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"]
            results.append(Result(
                pol.policies_equal(current, doc),
                f"{role}: inline policy {name} matches the trust-class map",
                "document differs from iam_policies.exec_policy",
            ))

    attached = [p["PolicyName"] for p in
                iam.list_attached_role_policies(RoleName=role, MaxItems=1000)["AttachedPolicies"]]
    results.append(Result(
        not attached,
        f"{role}: no attached managed policies",
        f"unexpected attached policy {', '.join(attached)} (not detached)" if attached else "",
    ))
    return results


def verify_structure(iam, account: str, region: str) -> list[Result]:
    results = []

    task_boundary_arn = pol.policy_arn(pol.TASK_BOUNDARY_NAME, account)
    exec_boundary_arn = pol.policy_arn(pol.EXEC_BOUNDARY_NAME, account)
    for arn, expected in ((task_boundary_arn, pol.task_boundary()),
                          (exec_boundary_arn, pol.exec_boundary(account, region))):
        name = arn.rsplit("/", 1)[-1]
        try:
            doc, vid = _boundary_doc(iam, arn)
            results.append(Result(pol.policies_equal(doc, expected),
                                  f"boundary {name}: default version matches iam_policies.py",
                                  f"default version {vid} differs (boundary widened or edited?)"))
        except ClientError as e:
            if _code(e) != "NoSuchEntity":
                raise
            results.append(Result(False, f"boundary {name}: exists", "policy not found"))

    for task in pol.TASKS:
        results += _check_role(iam, pol.TASK_ROLES[task], pol.task_trust_policy(account, region),
                               task_boundary_arn, {})
    for task in pol.TASKS:
        results += _check_role(iam, pol.EXEC_ROLES[task], pol.exec_trust_policy(account, region),
                               exec_boundary_arn,
                               {pol.EXEC_INLINE_POLICY: pol.exec_policy(task, account, region)})

    label = f"{pol.LEGACY_EXEC_ROLE}: no {pol.LEGACY_SECRET_POLICY} inline policy"
    try:
        names = iam.list_role_policies(RoleName=pol.LEGACY_EXEC_ROLE, MaxItems=1000)["PolicyNames"]
        results.append(Result(pol.LEGACY_SECRET_POLICY not in names, label,
                              f"{pol.LEGACY_SECRET_POLICY} is still attached"))
    except ClientError as e:
        if _code(e) != "NoSuchEntity":
            raise
        results.append(Result(True, label, "role does not exist"))
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Behavioural checks
# ─────────────────────────────────────────────────────────────────────────────

def behaviour_cases(account: str, region: str, secret_arns: dict, legacy_role_exists: bool) -> list[Case]:
    """Every allow/deny pair from the specs, as simulator cases.

    secret_arns maps secret name -> its real ARN (from DescribeSecret).
    """
    cases = []
    real = [secret_arns[s] for s in pol.ALL_SECRETS if s in secret_arns]

    # Task roles
    for task in pol.TASKS:
        role = pol.TASK_ROLES[task]
        # (a) sandbox-credentials-are-useless list
        for action in pol.DENIED_TASK_ROLE_ACTIONS:
            cases.append(Case(role, action, "*", False, note="denied-action list"))
        # (d) task roles can't read secrets
        for arn in real:
            cases.append(Case(role, "secretsmanager:GetSecretValue", arn, False))
        # (b) over-broad policy is still capped by the boundary
        for arn in real:
            cases.append(Case(role, "secretsmanager:GetSecretValue", arn, False, extra="allow-all",
                              note="with Allow *:* supplied to the simulator"))

    # Execution roles
    repo = pol.ecr_repo_arn(account, region)
    other_repo = pol.ecr_repo_arn(account, region, "some-other-repo")
    for task in pol.TASKS:
        role = pol.EXEC_ROLES[task]
        own = set(pol.SECRET_MAP[task])
        # (d) own secrets allowed, everything else denied
        for name in pol.ALL_SECRETS:
            if name in secret_arns:
                cases.append(Case(role, "secretsmanager:GetSecretValue", secret_arns[name], name in own))
        cases.append(Case(role, "secretsmanager:GetSecretValue", lookalike_secret_arn(account, region),
                          False, note="lookalike secret name"))
        # Logs: own group only
        for other_task, group in pol.LOG_GROUPS.items():
            for action in pol.LOG_WRITE_ACTIONS:
                cases.append(Case(role, action, log_stream_arn(group, account, region), other_task == task))
        # ECR: ai-agents repository only
        cases.append(Case(role, "ecr:GetAuthorizationToken", "*", True))
        for action in pol.ECR_PULL_ACTIONS:
            cases.append(Case(role, action, repo, True))
        cases.append(Case(role, "ecr:BatchGetImage", other_repo, False))
        # (c) out-of-scope grant capped by the boundary
        cases.append(Case(role, "s3:GetObject", "arn:aws:s3:::any-bucket/any-key", False))
        cases.append(Case(role, "s3:GetObject", "arn:aws:s3:::any-bucket/any-key", False, extra="allow-s3",
                          note="with Allow s3:* supplied to the simulator"))

    # Legacy shared execution role: no secret access any more
    if legacy_role_exists:
        for arn in real:
            cases.append(Case(pol.LEGACY_EXEC_ROLE, "secretsmanager:GetSecretValue", arn, False))
    return cases


def _simulate(iam, account: str, case: Case) -> str:
    kwargs = {
        "PolicySourceArn": pol.role_arn(case.role, account),
        "ActionNames": [case.action],
        "ResourceArns": [case.resource],
    }
    if case.extra:
        kwargs["PolicyInputList"] = [json.dumps(EXTRA_POLICIES[case.extra])]
    resp = iam.simulate_principal_policy(**kwargs)
    return resp["EvaluationResults"][0]["EvalDecision"]


def verify_behaviour(iam, sm, account: str, region: str) -> list[Result]:
    results = []
    secret_arns = {}
    for name in pol.ALL_SECRETS:
        try:
            secret_arns[name] = sm.describe_secret(SecretId=name)["ARN"]
        except ClientError as e:
            if _code(e) != "ResourceNotFoundException":
                raise
            results.append(Result(False, f"secret {name}: exists", "secret not found; its checks were skipped"))

    try:
        iam.get_role(RoleName=pol.LEGACY_EXEC_ROLE)
        legacy_exists = True
    except ClientError as e:
        if _code(e) != "NoSuchEntity":
            raise
        legacy_exists = False

    for case in behaviour_cases(account, region, secret_arns, legacy_exists):
        expected = "allowed" if case.expect_allowed else "denied"
        label = f"{case.role}  {case.action}  {case.resource}  expect {expected}"
        if case.note:
            label += f"  ({case.note})"
        try:
            decision = _simulate(iam, account, case)
        except ClientError as e:
            results.append(Result(False, label, f"simulator error: {_code(e)} {e}"))
            continue
        got_allowed = decision == "allowed"
        results.append(Result(got_allowed == case.expect_allowed, label, f"got {decision}"))
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Report
# ─────────────────────────────────────────────────────────────────────────────

def print_results(results: list[Result]):
    for r in results:
        if r.passed:
            print(f"  PASS  {r.label}")
        else:
            print(f"  FAIL  {r.label}  —  {r.detail}")


def run_verification(iam, sm, account: str, region: str) -> bool:
    """Run all checks, print one line per check, and return True if all passed."""
    print("\n  Structural checks")
    structural = verify_structure(iam, account, region)
    print_results(structural)
    print("\n  Behavioural checks (IAM policy simulator)")
    behavioural = verify_behaviour(iam, sm, account, region)
    print_results(behavioural)

    results = structural + behavioural
    failed = [r for r in results if not r.passed]
    print(f"\n  {len(results) - len(failed)}/{len(results)} checks passed", end="")
    print(f", {len(failed)} FAILED" if failed else "")
    return not failed
