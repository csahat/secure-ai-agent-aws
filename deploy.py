#!/usr/bin/env python3
"""
deploy.py — Automated AWS deployment for the AI Agent Option B (3-task) architecture.

Usage (works in cmd.exe, PowerShell, or any terminal):
    1. Copy deploy.env.example to deploy.env and fill in your values
    2. Run:  python deploy.py

    Read-only IAM check of an existing deployment (no changes, no Docker):
             python deploy.py --verify-only

The script loads deploy.env automatically — no shell env var setup needed.

Required fields in deploy.env (see deploy.env.example):
    AWS_ACCOUNT_ID        12-digit AWS account ID
    AWS_DEFAULT_REGION    e.g. us-east-1
    AWS_ACCESS_KEY_ID     AWS access key
    AWS_SECRET_ACCESS_KEY AWS secret key
    OPENAI_API_KEY        Stored in Secrets Manager
    TAVILY_API_KEY        Stored in Secrets Manager
    ALPHAVANTAGE_API_KEY  Stored in Secrets Manager

Optional fields in deploy.env:
    ACM_CERT_ARN          ACM certificate ARN — if set, ALB uses HTTPS/443,
                          otherwise falls back to HTTP/80 for testing
    OPENAI_MODEL          LLM model name (default: gpt-4o)
"""

import os
import sys
import json
import time
import base64
import subprocess
from pathlib import Path

from dotenv import load_dotenv
import boto3
from botocore.exceptions import ClientError

import iam_policies as pol
import iam_verify

# Load deploy.env from the same directory as this script (if it exists).
# Values already set in the shell environment take precedence.
# DEPLOY_SKIP_DOTENV=1 (set by the unit tests) skips it so tests never read real secrets.
_env_file = Path(__file__).parent / "deploy.env"
if _env_file.exists() and os.environ.get("DEPLOY_SKIP_DOTENV") != "1":
    load_dotenv(_env_file, override=False)
    print(f"Loaded configuration from {_env_file}")

# ─────────────────────────────────────────────────────────────────────────────
# Configuration — all read from environment variables
# ─────────────────────────────────────────────────────────────────────────────

ACCOUNT_ID   = os.environ.get("AWS_ACCOUNT_ID", "")
REGION       = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
OPENAI_KEY   = os.environ.get("OPENAI_API_KEY", "")
TAVILY_KEY   = os.environ.get("TAVILY_API_KEY", "")
AV_KEY       = os.environ.get("ALPHAVANTAGE_API_KEY", "")
CERT_ARN     = os.environ.get("ACM_CERT_ARN", "")
OPENAI_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o")

CLUSTER_NAME = "ai-agents"
ECR_REPO     = "ai-agents"
NAMESPACE    = "ai-agents"

ECR_IMAGE = f"{ACCOUNT_ID}.dkr.ecr.{REGION}.amazonaws.com/{ECR_REPO}:latest"

SECRETS = {
    "/ai-agents/openai-api-key":       OPENAI_KEY,
    "/ai-agents/tavily-api-key":       TAVILY_KEY,
    "/ai-agents/alphavantage-api-key": AV_KEY,
}

LOG_GROUPS = [
    "/ai-agents/orchestrator",
    "/ai-agents/data-agents",
    "/ai-agents/code-sandbox",
]

TASK_DEF_FILES = [
    "task-definitions/orchestrator.json",
    "task-definitions/data-agents.json",
    "task-definitions/code-sandbox.json",
]


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def step(title: str):
    print(f"\n{'─'*60}\n{title}\n{'─'*60}")


def ok(msg: str):
    print(f"  ✓ {msg}")


def info(msg: str):
    print(f"  → {msg}")


def run_cmd(cmd: list[str]) -> str:
    """Run a subprocess command, print it, raise on failure, return stdout."""
    print(f"  $ {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"  STDERR: {result.stderr.strip()}")
        raise RuntimeError(f"Command failed: {' '.join(cmd)}")
    return result.stdout.strip()


def validate_env():
    missing = []
    if not ACCOUNT_ID:   missing.append("AWS_ACCOUNT_ID")
    if not OPENAI_KEY:   missing.append("OPENAI_API_KEY")
    if not TAVILY_KEY:   missing.append("TAVILY_API_KEY")
    if not AV_KEY:       missing.append("ALPHAVANTAGE_API_KEY")
    if missing:
        print(f"ERROR: Missing required environment variables: {', '.join(missing)}")
        print("Copy deploy.env.example to deploy.env, fill it in, then load it before running.")
        sys.exit(1)


def get_clients() -> dict:
    session = boto3.Session(region_name=REGION)
    return {
        "sm":    session.client("secretsmanager"),
        "iam":   session.client("iam"),
        "logs":  session.client("logs"),
        "ecr":   session.client("ecr"),
        "ecs":   session.client("ecs"),
        "ec2":   session.client("ec2"),
        "elbv2": session.client("elbv2"),
        "acm":   session.client("acm"),
    }


def create_or_skip(label: str, fn, exists_check, *args, **kwargs):
    """Call fn() unless exists_check() returns True."""
    try:
        if exists_check():
            ok(f"{label} already exists — skipping")
            return None
    except Exception:
        pass
    result = fn(*args, **kwargs)
    ok(f"{label} created")
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Step 1 — Secrets Manager
# ─────────────────────────────────────────────────────────────────────────────

def create_secrets(sm):
    step("Step 1 — Storing API keys in Secrets Manager")
    for name, value in SECRETS.items():
        try:
            sm.describe_secret(SecretId=name)
            ok(f"{name} already exists — skipping")
        except sm.exceptions.ResourceNotFoundException:
            sm.create_secret(Name=name, SecretString=value)
            ok(f"{name} created")


# ─────────────────────────────────────────────────────────────────────────────
# Step 2 — IAM Roles
# ─────────────────────────────────────────────────────────────────────────────

# Every IAM (and related) permission the deployer identity needs. Printed when
# the IAM step hits AccessDenied, and documented in deploy.env.example.
DEPLOYER_IAM_PERMISSIONS = [
    "iam:GetRole", "iam:CreateRole", "iam:UpdateAssumeRolePolicy",
    "iam:PutRolePermissionsBoundary",
    "iam:ListRolePolicies", "iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
    "iam:ListAttachedRolePolicies",
    "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions",
    "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
    "iam:SimulatePrincipalPolicy",
    "iam:PassRole (on the six ai-agent-* roles)",
    "iam:CreateServiceLinkedRole (ecs.amazonaws.com, first deploy only)",
    "secretsmanager:DescribeSecret (verification)",
]

IAM_ROLE_PROPAGATION_SECONDS = 10


def _error_code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def ensure_role(iam, role_name: str, trust_doc: dict, boundary_arn: str) -> tuple[str, bool]:
    """Create the role, or bring an existing one into line. Returns (arn, created).

    Existing roles are never skipped: their trust policy and permissions boundary
    are updated whenever they differ from the target.
    Unchanged roles get no write calls, so re-running is a no-op.
    """
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except ClientError as e:
        if _error_code(e) != "NoSuchEntity":
            raise
        resp = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust_doc),
            PermissionsBoundary=boundary_arn,
            Description="Managed by deploy.py (ai-agents)",
        )
        ok(f"IAM role {role_name} created (boundary {boundary_arn.rsplit('/', 1)[-1]})")
        return resp["Role"]["Arn"], True

    if pol.policies_equal(role["AssumeRolePolicyDocument"], trust_doc):
        ok(f"IAM role {role_name}: trust policy up to date")
    else:
        iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=json.dumps(trust_doc))
        ok(f"IAM role {role_name}: trust policy updated")

    current_boundary = role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    if current_boundary == boundary_arn:
        ok(f"IAM role {role_name}: permissions boundary up to date")
    else:
        iam.put_role_permissions_boundary(RoleName=role_name, PermissionsBoundary=boundary_arn)
        ok(f"IAM role {role_name}: permissions boundary set to {boundary_arn.rsplit('/', 1)[-1]}")
    return role["Arn"], False


def ensure_inline_policy(iam, role_name: str, policy_name: str, document: dict):
    """Put an inline policy on a role unless it already matches."""
    try:
        current = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)["PolicyDocument"]
        if pol.policies_equal(current, document):
            ok(f"IAM role {role_name}: inline policy {policy_name} up to date")
            return
    except ClientError as e:
        if _error_code(e) != "NoSuchEntity":
            raise
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(document))
    ok(f"IAM role {role_name}: inline policy {policy_name} applied")


def version_to_prune(versions: list[dict]) -> str | None:
    """Pick the policy version to delete before adding a new one.

    IAM allows at most 5 versions per managed policy. Returns the oldest
    non-default version id when there are already 5, otherwise None.
    """
    if len(versions) < 5:
        return None
    candidates = [v for v in versions if not v["IsDefaultVersion"]]
    if not candidates:
        return None
    return min(candidates, key=lambda v: v["CreateDate"])["VersionId"]


def ensure_managed_policy(iam, name: str, document: dict, account: str = None) -> str:
    """Create a customer-managed policy, or make its default version match document.

    Documents are compared after URL-decoding and parsing, so key order and
    encoding never count as a change (no new version on a no-op run).
    """
    arn = pol.policy_arn(name, account or ACCOUNT_ID)
    try:
        policy = iam.get_policy(PolicyArn=arn)["Policy"]
    except ClientError as e:
        if _error_code(e) != "NoSuchEntity":
            raise
        iam.create_policy(
            PolicyName=name,
            PolicyDocument=json.dumps(document),
            Description="Permissions boundary managed by deploy.py (ai-agents)",
        )
        ok(f"Managed policy {name} created")
        return arn

    current = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])
    if pol.policies_equal(current["PolicyVersion"]["Document"], document):
        ok(f"Managed policy {name} up to date ({policy['DefaultVersionId']})")
        return arn

    versions = iam.list_policy_versions(PolicyArn=arn)["Versions"]
    prune = version_to_prune(versions)
    if prune:
        iam.delete_policy_version(PolicyArn=arn, VersionId=prune)
        info(f"Managed policy {name}: deleted oldest non-default version {prune} (limit is 5)")
    iam.create_policy_version(PolicyArn=arn, PolicyDocument=json.dumps(document), SetAsDefault=True)
    ok(f"Managed policy {name} updated (new default version)")
    return arn


def create_iam_roles(iam) -> dict:
    """Converge the two boundaries, three task roles and three execution roles.

    Task roles: restricted trust, task boundary, no policies (the services make
    no AWS calls). Execution roles: restricted trust, exec boundary, one inline
    'exec-access' policy built from the trust-class secret map.
    Nothing is attached to the legacy ecsTaskExecutionRole any more.
    """
    step("Step 2 — Creating / converging IAM roles and permissions boundaries")

    task_boundary_arn = ensure_managed_policy(iam, pol.TASK_BOUNDARY_NAME, pol.task_boundary(), ACCOUNT_ID)
    exec_boundary_arn = ensure_managed_policy(
        iam, pol.EXEC_BOUNDARY_NAME, pol.exec_boundary(ACCOUNT_ID, REGION), ACCOUNT_ID)

    arns = {"task": {}, "exec": {}}
    created_any = False

    for task in pol.TASKS:
        arn, created = ensure_role(
            iam, pol.TASK_ROLES[task], pol.task_trust_policy(ACCOUNT_ID, REGION), task_boundary_arn)
        arns["task"][task] = arn
        created_any |= created

    for task in pol.TASKS:
        role = pol.EXEC_ROLES[task]
        arn, created = ensure_role(
            iam, role, pol.exec_trust_policy(ACCOUNT_ID, REGION), exec_boundary_arn)
        ensure_inline_policy(iam, role, pol.EXEC_INLINE_POLICY, pol.exec_policy(task, ACCOUNT_ID, REGION))
        arns["exec"][task] = arn
        created_any |= created

    if created_any:
        info(f"Waiting {IAM_ROLE_PROPAGATION_SECONDS} seconds for new IAM roles to propagate...")
        time.sleep(IAM_ROLE_PROPAGATION_SECONDS)
    return arns


def run_iam_step(fn, *args, **kwargs):
    """Run an IAM step; on AccessDenied, explain what the deployer is missing and exit 1."""
    try:
        return fn(*args, **kwargs)
    except ClientError as e:
        if _error_code(e) not in ("AccessDenied", "AccessDeniedException"):
            raise
        print("\nERROR: AWS denied an IAM call made by deploy.py.")
        print(f"  {e.response['Error'].get('Message', str(e))}")
        print("\n  The credentials in deploy.env need these permissions:")
        for perm in DEPLOYER_IAM_PERMISSIONS:
            print(f"    - {perm}")
        print("\n  Grant the missing permission, then re-run:  python deploy.py\n")
        sys.exit(1)


def remove_legacy_exec_grant(iam):
    """Delete only the SecretsManagerRead inline policy from ecsTaskExecutionRole.

    The role and its managed policies are left alone: the name is AWS's
    conventional default and may be used by other workloads.
    Run only after the services are stable on the new execution roles.
    """
    step("Step 12 — Removing the legacy secret grant from ecsTaskExecutionRole")
    try:
        iam.delete_role_policy(RoleName=pol.LEGACY_EXEC_ROLE, PolicyName=pol.LEGACY_SECRET_POLICY)
        ok(f"Removed inline policy {pol.LEGACY_SECRET_POLICY} from {pol.LEGACY_EXEC_ROLE}")
    except ClientError as e:
        if _error_code(e) != "NoSuchEntity":
            raise
        ok(f"{pol.LEGACY_EXEC_ROLE} has no {pol.LEGACY_SECRET_POLICY} policy — nothing to remove")


# ─────────────────────────────────────────────────────────────────────────────
# Step 3 — CloudWatch Log Groups
# ─────────────────────────────────────────────────────────────────────────────

def create_log_groups(logs):
    step("Step 3 — Creating CloudWatch log groups")
    existing = {
        g["logGroupName"]
        for g in logs.describe_log_groups(logGroupNamePrefix="/ai-agents/")["logGroups"]
    }
    for name in LOG_GROUPS:
        if name in existing:
            ok(f"{name} already exists — skipping")
        else:
            logs.create_log_group(logGroupName=name)
            ok(f"{name} created")


# ─────────────────────────────────────────────────────────────────────────────
# Step 4 — ECR + Docker build/push
# ─────────────────────────────────────────────────────────────────────────────

def check_docker_running():
    """Verify Docker daemon is reachable before attempting any docker commands."""
    result = subprocess.run(
        ["docker", "info"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print("\nERROR: Docker is not running.")
        print("  Please start Docker Desktop, wait for it to finish loading,")
        print("  then re-run:  python deploy.py\n")
        sys.exit(1)
    ok("Docker is running")


def build_and_push(ecr):
    step("Step 4 — Building Docker image and pushing to ECR")

    check_docker_running()

    # Create ECR repo if needed
    try:
        ecr.describe_repositories(repositoryNames=[ECR_REPO])
        ok(f"ECR repository {ECR_REPO} already exists")
    except ecr.exceptions.RepositoryNotFoundException:
        ecr.create_repository(repositoryName=ECR_REPO)
        ok(f"ECR repository {ECR_REPO} created")

    # Get ECR login token and authenticate Docker
    info("Authenticating Docker with ECR...")
    token_resp = ecr.get_authorization_token()
    auth_data  = token_resp["authorizationData"][0]
    token      = base64.b64decode(auth_data["authorizationToken"]).decode()
    username, password = token.split(":", 1)
    registry   = auth_data["proxyEndpoint"]

    # Pass the password via stdin so it never appears on the command line or in logs.
    print(f"  $ docker login --username {username} --password-stdin {registry}")
    result = subprocess.run(
        ["docker", "login", "--username", username, "--password-stdin", registry],
        input=password,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker login failed: {result.stderr.strip()}")
    ok("Docker authenticated with ECR")

    # Build
    info("Building image (this may take a few minutes)...")
    run_cmd(["docker", "build", "-t", ECR_REPO, "."])
    ok("Image built")

    # Tag and push
    run_cmd(["docker", "tag", f"{ECR_REPO}:latest", ECR_IMAGE])
    info("Pushing image to ECR...")
    run_cmd(["docker", "push", ECR_IMAGE])
    ok(f"Image pushed to {ECR_IMAGE}")


# ─────────────────────────────────────────────────────────────────────────────
# Step 5 — Register Task Definitions
# ─────────────────────────────────────────────────────────────────────────────

def load_task_definitions(files=None) -> dict:
    """Read task-definition files, fill in placeholders, keyed by trust class."""
    tds = {}
    for path in files or TASK_DEF_FILES:
        raw = Path(path).read_text()
        # Replace placeholders with real values
        raw = raw.replace("ACCOUNT_ID", ACCOUNT_ID).replace("REGION", REGION)
        td  = json.loads(raw)

        # Remove the comment key (not a valid ECS field)
        td.pop("comment", None)

        # Inject current model env var into each container definition
        for container in td.get("containerDefinitions", []):
            env = container.get("environment", [])
            for e in env:
                if e["name"] == "OPENAI_MODEL":
                    e["value"] = OPENAI_MODEL

        task = pol.task_for_family(td.get("family", ""))
        if task is None:
            print(f"\nERROR: {path}: unknown task family {td.get('family')!r}.")
            sys.exit(1)
        tds[task] = td
    return tds


def precheck_task_definitions(tds: dict) -> list[str]:
    """Deploy-time control: secrets must be allowed by the trust-class map, and
    each trust class must use its own task and execution role. IAM enforces the
    secret split independently (the execution role can't read other secrets)."""
    errors = []
    for task, td in tds.items():
        for value_from in pol.check_task_definition_secrets(td, task):
            errors.append(f"{td['family']} ({task}) requests a secret its trust class may not receive: {value_from}")
    errors.extend(pol.check_distinct_roles(tds))
    return errors


def register_task_definitions(ecs, files=None):
    step("Step 5 — Registering ECS task definitions")

    tds = load_task_definitions(files)
    errors = precheck_task_definitions(tds)
    if errors:
        print("\nERROR: Task definitions failed the pre-registration check. Nothing was registered.")
        for err in errors:
            print(f"  ✗ {err}")
        print("\n  Allowed secrets per trust class are defined in iam_policies.SECRET_MAP.\n")
        sys.exit(1)
    ok("Task definitions passed the secret and role checks")

    for td in tds.values():
        ecs.register_task_definition(**td)
        ok(f"{td['family']} registered (execution role {td['executionRoleArn'].rsplit('/', 1)[-1]})")


# ─────────────────────────────────────────────────────────────────────────────
# Step 6 — VPC + Networking
# ─────────────────────────────────────────────────────────────────────────────

def tag(client, resource_id: str, name: str):
    client.create_tags(
        Resources=[resource_id],
        Tags=[{"Key": "Name", "Value": f"ai-agents-{name}"}],
    )


def find_tagged(ec2, resource_type: str, name_value: str) -> str | None:
    """Return the ID of an existing resource with the given Name tag, or None."""
    resp = ec2.describe_tags(Filters=[
        {"Name": "resource-type", "Values": [resource_type]},
        {"Name": "key",           "Values": ["Name"]},
        {"Name": "value",         "Values": [name_value]},
    ])
    items = resp.get("Tags", [])
    return items[0]["ResourceId"] if items else None


def create_networking(ec2) -> dict:
    step("Step 6 — Creating VPC and network infrastructure")

    # VPC
    vpc_id = find_tagged(ec2, "vpc", "ai-agents-vpc")
    if vpc_id:
        ok(f"VPC {vpc_id} already exists — skipping")
    else:
        vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        tag(ec2, vpc_id, "vpc")
        ok(f"VPC {vpc_id} created")

    # Both DNS attributes must be enabled for VPC Interface Endpoint private DNS to resolve.
    # Apply unconditionally — idempotent and safe to repeat on existing VPCs.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    ok(f"VPC DNS support and hostnames enabled on {vpc_id}")

    # Subnets
    def ensure_subnet(cidr, az_suffix, name, public=False) -> str:
        sid = find_tagged(ec2, "subnet", f"ai-agents-{name}")
        if sid:
            ok(f"Subnet {name} ({sid}) already exists — skipping")
            return sid
        sid = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=cidr,
            AvailabilityZone=f"{REGION}{az_suffix}",
        )["Subnet"]["SubnetId"]
        if public:
            ec2.modify_subnet_attribute(SubnetId=sid, MapPublicIpOnLaunch={"Value": True})
        tag(ec2, sid, name)
        ok(f"Subnet {name} ({sid}) created")
        return sid

    pub_subnet_a  = ensure_subnet("10.0.0.0/24", "a", "pub-a",  public=True)
    pub_subnet_b  = ensure_subnet("10.0.1.0/24", "b", "pub-b",  public=True)
    priv_subnet_a = ensure_subnet("10.0.2.0/24", "a", "priv-a")
    priv_subnet_b = ensure_subnet("10.0.3.0/24", "b", "priv-b")

    # Internet Gateway
    igw_id = find_tagged(ec2, "internet-gateway", "ai-agents-igw")
    if igw_id:
        ok(f"IGW {igw_id} already exists — skipping")
    else:
        igw_id = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
        tag(ec2, igw_id, "igw")
        ok(f"IGW {igw_id} created and attached")

    # Elastic IP + NAT Gateway
    nat_id = find_tagged(ec2, "natgateway", "ai-agents-nat")
    if nat_id:
        ok(f"NAT Gateway {nat_id} already exists — skipping")
    else:
        eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
        tag(ec2, eip, "eip")
        nat_id = ec2.create_nat_gateway(
            SubnetId=pub_subnet_a,
            AllocationId=eip,
        )["NatGateway"]["NatGatewayId"]
        tag(ec2, nat_id, "nat")
        info(f"NAT Gateway {nat_id} creating — waiting up to 90 seconds...")
        waiter = ec2.get_waiter("nat_gateway_available")
        waiter.wait(NatGatewayIds=[nat_id])
        ok(f"NAT Gateway {nat_id} available")

    # Route table: public subnets → IGW
    def ensure_route_table(name, gateway_type, gateway_id, subnets) -> str:
        rtb_id = find_tagged(ec2, "route-table", f"ai-agents-{name}")
        if rtb_id:
            routes = ec2.describe_route_tables(
                RouteTableIds=[rtb_id],
            )["RouteTables"][0]["Routes"]
            for r in routes:
                if r.get("DestinationCidrBlock") == "0.0.0.0/0":
                    current_gw = r.get("GatewayId") or r.get("NatGatewayId")
                    if current_gw != gateway_id:
                        gw_key = "GatewayId" if gateway_type == "igw" else "NatGatewayId"
                        ec2.replace_route(
                            RouteTableId=rtb_id,
                            DestinationCidrBlock="0.0.0.0/0",
                            **{gw_key: gateway_id},
                        )
                        ok(f"Route table {name}: updated stale route → {gateway_id}")
                    break
            ok(f"Route table {name} ({rtb_id}) already exists — verified")
        else:
            rtb_id = ec2.create_route_table(VpcId=vpc_id)["RouteTable"]["RouteTableId"]
            tag(ec2, rtb_id, name)
            kwargs = {"RouteTableId": rtb_id, "DestinationCidrBlock": "0.0.0.0/0"}
            if gateway_type == "igw":
                kwargs["GatewayId"] = gateway_id
            else:
                kwargs["NatGatewayId"] = gateway_id
            ec2.create_route(**kwargs)
            for sid in subnets:
                ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=sid)
            ok(f"Route table {name} ({rtb_id}) created")
        return rtb_id

    ensure_route_table("rtb-pub",  "igw", igw_id, [pub_subnet_a,  pub_subnet_b])
    ensure_route_table("rtb-priv", "nat", nat_id,  [priv_subnet_a, priv_subnet_b])

    return {
        "vpc_id":        vpc_id,
        "pub_subnets":   [pub_subnet_a,  pub_subnet_b],
        "priv_subnets":  [priv_subnet_a, priv_subnet_b],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Step 7 — Security Groups
# ─────────────────────────────────────────────────────────────────────────────

def ensure_sg(ec2, name: str, description: str, vpc_id: str) -> str:
    resp = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [name]},
        {"Name": "vpc-id",     "Values": [vpc_id]},
    ])
    if resp["SecurityGroups"]:
        sg_id = resp["SecurityGroups"][0]["GroupId"]
        ok(f"Security group {name} ({sg_id}) already exists — skipping")
        return sg_id
    sg_id = ec2.create_security_group(
        GroupName=name, Description=description, VpcId=vpc_id,
    )["GroupId"]
    ok(f"Security group {name} ({sg_id}) created")
    return sg_id


def add_ingress(ec2, sg_id: str, port: int, source_sg: str | None = None, cidr: str | None = None):
    """Add an ingress rule, ignoring duplicate errors."""
    kwargs = {"GroupId": sg_id, "IpProtocol": "tcp", "FromPort": port, "ToPort": port}
    if source_sg:
        kwargs["IpPermissions"] = [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                                    "UserIdGroupPairs": [{"GroupId": source_sg}]}]
        kwargs.pop("IpProtocol"); kwargs.pop("FromPort"); kwargs.pop("ToPort")
    elif cidr:
        kwargs["CidrIp"] = cidr
    try:
        if "IpPermissions" in kwargs:
            ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=kwargs["IpPermissions"])
        else:
            ec2.authorize_security_group_ingress(**kwargs)
    except ClientError as e:
        if e.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise


def revoke_all_egress(ec2, sg_id: str):
    """Remove the default allow-all egress from a security group."""
    try:
        ec2.revoke_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        )
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("InvalidPermission.NotFound", "InvalidGroup.NotFound"):
            raise


def add_egress(ec2, sg_id: str, port: int, cidr: str):
    """Add a TCP egress rule, ignoring duplicate errors."""
    try:
        ec2.authorize_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort":   port,
                "ToPort":     port,
                "IpRanges":   [{"CidrIp": cidr}],
            }],
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise


def create_security_groups(ec2, vpc_id: str) -> dict:
    step("Step 7 — Creating security groups")

    alb_sg  = ensure_sg(ec2, "ai-agents-alb-sg",    "ALB public ingress",             vpc_id)
    orch_sg = ensure_sg(ec2, "ai-agent-orch-sg",     "Orchestrator inbound from ALB",  vpc_id)
    data_sg = ensure_sg(ec2, "ai-agent-data-sg",     "Data agents inbound from orch",  vpc_id)
    sand_sg = ensure_sg(ec2, "ai-agent-sandbox-sg",  "Code sandbox inbound from orch", vpc_id)
    ep_sg   = ensure_sg(ec2, "ai-agent-endpoint-sg", "VPC interface endpoints",        vpc_id)

    port = 443 if CERT_ARN else 80
    add_ingress(ec2, alb_sg,  port,  cidr="0.0.0.0/0")
    add_ingress(ec2, orch_sg, 8000, source_sg=alb_sg)
    add_ingress(ec2, data_sg, 8001, source_sg=orch_sg)
    add_ingress(ec2, sand_sg, 8002, source_sg=orch_sg)

    # VPC endpoint SG — accepts HTTPS from all task security groups
    add_ingress(ec2, ep_sg, 443, source_sg=sand_sg)
    add_ingress(ec2, ep_sg, 443, source_sg=data_sg)
    add_ingress(ec2, ep_sg, 443, source_sg=orch_sg)

    # Sandbox egress: HTTPS only (port 443) — VPC endpoints, S3 for ECR, and internet for OpenAI API
    revoke_all_egress(ec2, sand_sg)
    # Retrieve the S3 Prefix List ID for the region
    pl_resp = ec2.describe_managed_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [f"com.amazonaws.{REGION}.s3"]}]
    )
    s3_pl_id = pl_resp["PrefixLists"][0]["PrefixListId"]

    # Allow outbound HTTPS to S3 for ECR image layer downloads
    try:
        ec2.authorize_security_group_egress(
            GroupId=sand_sg,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "PrefixListIds": [{"PrefixListId": s3_pl_id}],
            }],
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise
    ok(f"Code sandbox egress: HTTPS to S3 Prefix List ({s3_pl_id}) allowed for ECR pulls")

    add_egress(ec2, sand_sg, 443, cidr="10.0.0.0/16")
    ok("Code sandbox egress: HTTPS to VPC only (for VPC endpoints)")

    add_egress(ec2, sand_sg, 443, cidr="0.0.0.0/0")
    ok("Code sandbox egress: HTTPS to internet (required for OpenAI API)")

    # Verify sandbox egress rules are actually in place
    sg_resp = ec2.describe_security_groups(GroupIds=[sand_sg])
    egress_rules = sg_resp["SecurityGroups"][0].get("IpPermissionsEgress", [])
    info(f"Code sandbox SG {sand_sg} has {len(egress_rules)} egress rule(s):")
    has_internet_rule = False
    for rule in egress_rules:
        proto = rule.get("IpProtocol", "?")
        from_port = rule.get("FromPort", "*")
        to_port = rule.get("ToPort", "*")
        cidrs = [r["CidrIp"] for r in rule.get("IpRanges", [])]
        pfx = [p["PrefixListId"] for p in rule.get("PrefixListIds", [])]
        info(f"  proto={proto} ports={from_port}-{to_port} cidrs={cidrs} prefixLists={pfx}")
        if "0.0.0.0/0" in cidrs and str(from_port) == "443":
            has_internet_rule = True
    if has_internet_rule:
        ok("Verified: sandbox can reach the internet on port 443 (OpenAI API)")
    else:
        print("  WARNING: 0.0.0.0/0 egress rule on port 443 is MISSING — sandbox cannot reach OpenAI!")
        print("  Attempting to add it now...")
        add_egress(ec2, sand_sg, 443, cidr="0.0.0.0/0")
        ok("Added missing 0.0.0.0/0 egress rule")

    return {"alb": alb_sg, "orch": orch_sg, "data": data_sg, "sandbox": sand_sg, "endpoint": ep_sg}


# ─────────────────────────────────────────────────────────────────────────────
# Step 7b — VPC Interface Endpoints (allow sandbox to reach AWS APIs privately)
# ─────────────────────────────────────────────────────────────────────────────

# Services the code-sandbox needs at startup (secrets injection + image pull + logs).
# S3 must be an Interface endpoint (not Gateway) for the sandbox because:
#   - ECR redirects image layer downloads to pre-signed S3 URLs
#   - A Gateway endpoint works via route tables but the security group drops the
#     packet first (public S3 IPs are not in 10.0.0.0/16)
#   - An Interface endpoint gives S3 a private 10.x.x.x IP inside the VPC,
#     which the sandbox egress rule (10.0.0.0/16:443) allows through
INTERFACE_ENDPOINTS = [
    f"com.amazonaws.{REGION}.secretsmanager",
    f"com.amazonaws.{REGION}.ecr.api",
    f"com.amazonaws.{REGION}.ecr.dkr",
    f"com.amazonaws.{REGION}.logs"
]

def create_s3_gateway_endpoint(ec2, vpc_id: str):
    step("Step 7a — Creating FREE S3 Gateway Endpoint (for ECR image pulls)")
    
    # Get the private route table ID
    rtb_resp = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "tag:Name", "Values": ["ai-agents-rtb-priv"]}
    ])
    if not rtb_resp["RouteTables"]:
        raise RuntimeError("Private route table not found")
    rtb_id = rtb_resp["RouteTables"][0]["RouteTableId"]

    # Check if S3 Gateway Endpoint already exists
    service_name = f"com.amazonaws.{REGION}.s3"
    existing = ec2.describe_vpc_endpoints(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "vpc-endpoint-type", "Values": ["Gateway"]},
        {"Name": "service-name", "Values": [service_name]},
        {"Name": "vpc-endpoint-state", "Values": ["available", "pending"]}
    ])

    if existing["VpcEndpoints"]:
        ep_id = existing["VpcEndpoints"][0]["VpcEndpointId"]
        
        # Ensure it is attached to our private route table
        attached_rtbs = existing["VpcEndpoints"][0].get("RouteTableIds", [])
        if rtb_id not in attached_rtbs:
            ec2.modify_vpc_endpoint(VpcEndpointId=ep_id, AddRouteTableIds=[rtb_id])
            ok(f"S3 Gateway Endpoint ({ep_id}) attached to private route table")
        else:
            ok(f"S3 Gateway Endpoint ({ep_id}) already exists and is configured")
    else:
        # Create it
        resp = ec2.create_vpc_endpoint(
            VpcEndpointType="Gateway",
            VpcId=vpc_id,
            ServiceName=service_name,
            RouteTableIds=[rtb_id]
        )
        ok(f"S3 Gateway Endpoint created ({resp['VpcEndpoint']['VpcEndpointId']})")


def create_vpc_endpoints(ec2, vpc_id: str, priv_subnets: list, ep_sg: str):
    step("Step 7b — Creating / verifying VPC endpoints (private AWS API access for sandbox)")

    existing_resp = ec2.describe_vpc_endpoints(Filters=[
        {"Name": "vpc-id",            "Values": [vpc_id]},
        {"Name": "vpc-endpoint-type", "Values": ["Interface"]},
        {"Name": "service-name",      "Values": INTERFACE_ENDPOINTS},
    ])

    deleting = [
        ep for ep in existing_resp["VpcEndpoints"]
        if ep["State"] == "deleting"
    ]
    if deleting:
        deleting_ids = [ep["VpcEndpointId"] for ep in deleting]
        info(f"Waiting for {len(deleting)} endpoint(s) to finish deleting: {deleting_ids}")
        for _ in range(30):
            time.sleep(10)
            try:
                check = ec2.describe_vpc_endpoints(VpcEndpointIds=deleting_ids)
                still_deleting = [ep for ep in check["VpcEndpoints"] if ep["State"] == "deleting"]
                if not still_deleting:
                    break
            except ClientError as e:
                if "NotFound" in str(e):
                    break
                raise
        ok("All previous endpoints fully deleted")

    existing_by_service = {
        ep["ServiceName"]: ep
        for ep in existing_resp["VpcEndpoints"]
        if ep["State"] not in ("deleted", "deleting")
    }

    all_endpoint_ids = []

    for service in INTERFACE_ENDPOINTS:
        short = service.split(".")[-1]

        if service not in existing_by_service:
            # Create new endpoint
            resp  = ec2.create_vpc_endpoint(
                VpcEndpointType="Interface",
                VpcId=vpc_id,
                ServiceName=service,
                SubnetIds=priv_subnets,
                SecurityGroupIds=[ep_sg],
                PrivateDnsEnabled=True,
            )
            ep_id = resp["VpcEndpoint"]["VpcEndpointId"]
            all_endpoint_ids.append(ep_id)
            ok(f"{short} endpoint created ({ep_id})")
        else:
            ep     = existing_by_service[service]
            ep_id  = ep["VpcEndpointId"]
            all_endpoint_ids.append(ep_id)

            # Verify and fix configuration — previous runs may have created
            # endpoints without PrivateDnsEnabled or missing subnets/SGs.
            needs_update    = False
            add_subnets     = []
            add_sgs         = []

            if not ep.get("PrivateDnsEnabled", False):
                info(f"{short} endpoint has PrivateDnsEnabled=False — fixing...")
                needs_update = True

            existing_subnets = ep.get("SubnetIds", [])   # list of strings
            add_subnets = [s for s in priv_subnets if s not in existing_subnets]
            if add_subnets:
                info(f"{short} endpoint is missing subnets {add_subnets} — fixing...")
                needs_update = True

            existing_sgs = [g["GroupId"] for g in ep.get("Groups", [])]
            add_sgs = [g for g in [ep_sg] if g not in existing_sgs]
            if add_sgs:
                info(f"{short} endpoint is missing SG {add_sgs} — fixing...")
                needs_update = True

            if needs_update:
                kwargs = {"VpcEndpointId": ep_id, "PrivateDnsEnabled": True}
                if add_subnets:
                    kwargs["AddSubnetIds"] = add_subnets
                if add_sgs:
                    kwargs["AddSecurityGroupIds"] = add_sgs
                ec2.modify_vpc_endpoint(**kwargs)
                ok(f"{short} endpoint updated ({ep_id})")
            else:
                ok(f"{short} endpoint already correctly configured ({ep_id})")

    # Wait for ALL endpoints (new and updated) to reach 'available'.
    # This is the critical gate — tasks must not start until private DNS is live.
    info(f"Waiting for all {len(all_endpoint_ids)} endpoint(s) to reach 'available'...")
    for attempt in range(1, 49):    # up to 4 minutes (48 x 5s)
        resp   = ec2.describe_vpc_endpoints(VpcEndpointIds=all_endpoint_ids)
        states = {ep["VpcEndpointId"]: ep["State"] for ep in resp["VpcEndpoints"]}
        pending = [eid for eid, s in states.items() if s != "available"]
        if not pending:
            ok("All VPC endpoints are available and private DNS is active")
            break
        info(f"  Still pending ({attempt}/48): {len(pending)} endpoint(s) — retrying in 5 s...")
        time.sleep(5)
    else:
        print("\nERROR: VPC endpoints did not become available within 4 minutes.")
        print("  Open the VPC console → Endpoints and check their status.")
        print("  Then re-run: python deploy.py\n")
        sys.exit(1)

    # Print the private DNS names so we can confirm they resolve to 10.x.x.x IPs
    info("VPC endpoint private DNS names (should all show 10.x.x.x IPs from inside the VPC):")
    resp = ec2.describe_vpc_endpoints(VpcEndpointIds=all_endpoint_ids)
    for ep in resp["VpcEndpoints"]:
        short = ep["ServiceName"].split(".")[-1]
        dns_entries = [d["DnsName"] for d in ep.get("DnsEntries", []) if not d["DnsName"].startswith("*.")]
        info(f"  {short}: {dns_entries[:1]}")

    # Note: S3 is handled above as an Interface endpoint, not a Gateway endpoint.
    # Interface endpoint gives S3 a private VPC IP — required for the sandbox's
    # restricted egress (10.0.0.0/16 only) to allow ECR layer downloads via S3.


# ─────────────────────────────────────────────────────────────────────────────
# Step 8 — ECS Cluster
# ─────────────────────────────────────────────────────────────────────────────

def ensure_ecs_service_linked_role(iam):
    """
    Create the ECS service-linked role if it doesn't exist yet.
    On a brand-new AWS account ECS has never been used before, this role
    doesn't exist and AWS creates it lazily on first cluster creation —
    but the IAM propagation delay causes CreateCluster to fail.
    Creating it explicitly here avoids that race condition.
    """
    try:
        iam.create_service_linked_role(AWSServiceName="ecs.amazonaws.com")
        ok("ECS service-linked role created")
        info("Waiting 15 seconds for IAM propagation...")
        time.sleep(15)
    except ClientError as e:
        if e.response["Error"]["Code"] == "InvalidInput" and "has been taken" in str(e):
            ok("ECS service-linked role already exists — skipping")
        else:
            raise


def create_cluster(ecs, iam):
    step("Step 8 — Creating ECS cluster with Service Connect")

    ensure_ecs_service_linked_role(iam)

    resp = ecs.describe_clusters(clusters=[CLUSTER_NAME])
    active = [c for c in resp["clusters"] if c["status"] == "ACTIVE"]
    if active:
        ok(f"Cluster {CLUSTER_NAME} already exists — skipping")
        return

    # Retry up to 3 times in case IAM propagation needs a little more time
    for attempt in range(1, 4):
        try:
            ecs.create_cluster(
                clusterName=CLUSTER_NAME,
                serviceConnectDefaults={"namespace": NAMESPACE},
            )
            ok(f"Cluster {CLUSTER_NAME} created")
            return
        except ClientError as e:
            if "Service Linked Role is not ready" in str(e) and attempt < 3:
                info(f"IAM role not ready yet — retrying in 15 seconds (attempt {attempt}/3)...")
                time.sleep(15)
            else:
                raise


# ─────────────────────────────────────────────────────────────────────────────
# Step 9 — Application Load Balancer
# ─────────────────────────────────────────────────────────────────────────────

def validate_cert(acm) -> bool:
    """
    Check the ACM certificate status. Returns True if ISSUED (ready to use).
    Exits with a helpful message if it is still pending validation.
    """
    if not CERT_ARN:
        return False
    resp   = acm.describe_certificate(CertificateArn=CERT_ARN)
    cert   = resp["Certificate"]
    status = cert["Status"]
    domain = cert.get("DomainName", "")

    if status == "ISSUED":
        ok(f"ACM certificate for '{domain}' is ISSUED — ready to use")
        return True

    if status == "PENDING_VALIDATION":
        records = []
        for opt in cert.get("DomainValidationOptions", []):
            rv = opt.get("ResourceRecord", {})
            if rv:
                records.append(f"    {rv.get('Name')}  →  {rv.get('Value')}")

        print(f"\nERROR: ACM certificate is not yet validated (status: {status}).")
        print(f"  Domain: {domain}")
        print(f"  You must complete DNS validation before the ALB listener can use it.")
        if records:
            print(f"\n  Add these CNAME records to your DNS provider:")
            for r in records:
                print(r)
        print(f"\n  Once the records propagate (usually 5–30 minutes), re-run:")
        print(f"    python deploy.py\n")
        print(f"  Alternatively, leave ACM_CERT_ARN blank in deploy.env to use HTTP/80 for now.\n")
        sys.exit(1)

    # FAILED, REVOKED, EXPIRED, etc.
    print(f"\nERROR: ACM certificate status is '{status}' for domain '{domain}'.")
    print(f"  Please issue a new certificate and update ACM_CERT_ARN in deploy.env.\n")
    sys.exit(1)


def create_alb(elbv2, ec2, acm, vpc_id: str, pub_subnets: list, alb_sg: str) -> tuple[str, str]:
    step("Step 9 — Creating Application Load Balancer")

    # ALB
    resp = elbv2.describe_load_balancers()
    existing = [lb for lb in resp["LoadBalancers"] if lb["LoadBalancerName"] == "ai-agents-alb"]
    if existing:
        alb_arn = existing[0]["LoadBalancerArn"]
        alb_dns = existing[0]["DNSName"]
        ok(f"ALB ai-agents-alb already exists ({alb_dns}) — skipping")
    else:
        resp = elbv2.create_load_balancer(
            Name="ai-agents-alb",
            Subnets=pub_subnets,
            SecurityGroups=[alb_sg],
            Scheme="internet-facing",
            Type="application",
            IpAddressType="ipv4",
        )
        alb_arn = resp["LoadBalancers"][0]["LoadBalancerArn"]
        alb_dns = resp["LoadBalancers"][0]["DNSName"]
        ok(f"ALB created: {alb_dns}")

    # Target group
    resp = elbv2.describe_target_groups()
    existing_tg = [tg for tg in resp["TargetGroups"] if tg["TargetGroupName"] == "ai-agents-orch-tg"]
    if existing_tg:
        tg_arn = existing_tg[0]["TargetGroupArn"]
        ok(f"Target group already exists ({tg_arn}) — skipping")
    else:
        resp = elbv2.create_target_group(
            Name="ai-agents-orch-tg",
            Protocol="HTTP",
            Port=8000,
            VpcId=vpc_id,
            TargetType="ip",
            HealthCheckPath="/health",
            HealthCheckIntervalSeconds=30,
            HealthCheckTimeoutSeconds=5,
            HealthyThresholdCount=2,
            UnhealthyThresholdCount=3,
        )
        tg_arn = resp["TargetGroups"][0]["TargetGroupArn"]
        ok(f"Target group created: {tg_arn}")

    # Listener
    listeners = elbv2.describe_listeners(LoadBalancerArn=alb_arn)["Listeners"]
    if listeners:
        ok("ALB listener already exists — skipping")
    else:
        cert_ready = validate_cert(acm)
        listener_kwargs = {
            "LoadBalancerArn": alb_arn,
            "DefaultActions": [{"Type": "forward", "TargetGroupArn": tg_arn}],
        }
        if cert_ready:
            listener_kwargs.update({"Protocol": "HTTPS", "Port": 443,
                                    "Certificates": [{"CertificateArn": CERT_ARN}]})
        else:
            listener_kwargs.update({"Protocol": "HTTP", "Port": 80})
            info("No ACM_CERT_ARN set — using HTTP/80 (suitable for testing only)")
        elbv2.create_listener(**listener_kwargs)
        ok("ALB listener created")

    return alb_arn, tg_arn, alb_dns


# ─────────────────────────────────────────────────────────────────────────────
# Step 10 — ECS Services
# ─────────────────────────────────────────────────────────────────────────────

def network_config(subnets: list, sg: str, public_ip=False) -> dict:
    return {
        "awsvpcConfiguration": {
            "subnets":          subnets,
            "securityGroups":   [sg],
            "assignPublicIp":   "ENABLED" if public_ip else "DISABLED",
        }
    }


def service_exists(ecs, name: str) -> bool:
    resp = ecs.describe_services(cluster=CLUSTER_NAME, services=[name])
    return bool([s for s in resp["services"] if s["status"] == "ACTIVE"])


def create_services(ecs, priv_subnets: list, sgs: dict, tg_arn: str):
    step("Step 10 — Creating / updating ECS services")

    # ── Task 3: code-sandbox (no dependencies, deploy first)
    if service_exists(ecs, "code-sandbox"):
        ecs.update_service(
            cluster=CLUSTER_NAME,
            service="code-sandbox",
            taskDefinition="ai-agent-code-sandbox",
            forceNewDeployment=True,
        )
        ok("Service code-sandbox updated with latest task definition")
    else:
        ecs.create_service(
            cluster=CLUSTER_NAME,
            serviceName="code-sandbox",
            taskDefinition="ai-agent-code-sandbox",
            desiredCount=1,
            launchType="FARGATE",
            networkConfiguration=network_config(priv_subnets, sgs["sandbox"]),
            serviceConnectConfiguration={
                "enabled":   True,
                "namespace": NAMESPACE,
                "services":  [{
                    "portName":       "code-sandbox-8002",
                    "discoveryName":  "code-sandbox",
                    "clientAliases":  [{"port": 8002, "dnsName": "code-sandbox"}],
                }],
            },
        )
        ok("Service code-sandbox created")

    # ── Task 2: data-agents
    if service_exists(ecs, "data-agents"):
        ecs.update_service(
            cluster=CLUSTER_NAME,
            service="data-agents",
            taskDefinition="ai-agent-data",
            forceNewDeployment=True,
        )
        ok("Service data-agents updated with latest task definition")
    else:
        ecs.create_service(
            cluster=CLUSTER_NAME,
            serviceName="data-agents",
            taskDefinition="ai-agent-data",
            desiredCount=1,
            launchType="FARGATE",
            networkConfiguration=network_config(priv_subnets, sgs["data"]),
            serviceConnectConfiguration={
                "enabled":   True,
                "namespace": NAMESPACE,
                "services":  [{
                    "portName":       "data-agents-8001",
                    "discoveryName":  "data-agents",
                    "clientAliases":  [{"port": 8001, "dnsName": "data-agents"}],
                }],
            },
        )
        ok("Service data-agents created")

    # ── Task 1: orchestrator (depends on Tasks 2 and 3 being registered)
    if service_exists(ecs, "orchestrator"):
        ecs.update_service(
            cluster=CLUSTER_NAME,
            service="orchestrator",
            taskDefinition="ai-agent-orchestrator",
            forceNewDeployment=True,
        )
        ok("Service orchestrator updated with latest task definition")
    else:
        ecs.create_service(
            cluster=CLUSTER_NAME,
            serviceName="orchestrator",
            taskDefinition="ai-agent-orchestrator",
            desiredCount=1,
            launchType="FARGATE",
            networkConfiguration=network_config(priv_subnets, sgs["orch"]),
            loadBalancers=[{
                "targetGroupArn":   tg_arn,
                "containerName":    "orchestrator",
                "containerPort":    8000,
            }],
            serviceConnectConfiguration={
                "enabled":   True,
                "namespace": NAMESPACE,
            },
        )
        ok("Service orchestrator created")


# ─────────────────────────────────────────────────────────────────────────────
# Step 11 — Wait for services to stabilize
# ─────────────────────────────────────────────────────────────────────────────

def diagnose_services(ecs):
    """Called when services fail to stabilize. Prints the stop reason for every
    failed task so the user knows exactly what went wrong."""
    services = ["code-sandbox", "data-agents", "orchestrator"]
    print("\n  Diagnosing service failures...\n")

    svc_resp = ecs.describe_services(cluster=CLUSTER_NAME, services=services)
    for svc in svc_resp["services"]:
        name   = svc["serviceName"]
        events = svc.get("events", [])[:3]          # last 3 lifecycle events
        status = svc.get("status", "UNKNOWN")
        running = svc.get("runningCount", 0)
        desired = svc.get("desiredCount", 0)
        print(f"  Service: {name}  |  status={status}  running={running}/{desired}")
        for ev in events:
            print(f"    event: {ev['message']}")

        # Find stopped tasks for this service and surface their stop reason
        task_arns = ecs.list_tasks(
            cluster=CLUSTER_NAME,
            serviceName=name,
            desiredStatus="STOPPED",
        ).get("taskArns", [])

        if task_arns:
            tasks = ecs.describe_tasks(
                cluster=CLUSTER_NAME,
                tasks=task_arns[:3],
            )["tasks"]
            for task in tasks:
                stop_reason  = task.get("stoppedReason", "no reason given")
                task_short   = task["taskArn"].split("/")[-1]
                print(f"    stopped task {task_short}: {stop_reason}")
                for c in task.get("containers", []):
                    reason = c.get("reason", "")
                    exit_code = c.get("exitCode", "")
                    if reason or exit_code != "":
                        print(f"      container '{c['name']}': exitCode={exit_code}  reason={reason}")
        print()

    print("  Tip: open the ECS console → cluster 'ai-agents' → each service → 'Logs' tab")
    print(f"       or run: aws logs tail /ai-agents/<service-name> --follow --region {REGION}\n")


def force_restart_failing_services(ecs):
    """Force a new deployment on any service that has 0 running tasks so it
    picks up the now-available VPC endpoints rather than retrying stale tasks."""
    services = ["code-sandbox", "data-agents", "orchestrator"]
    resp = ecs.describe_services(cluster=CLUSTER_NAME, services=services)
    for svc in resp["services"]:
        if svc.get("runningCount", 0) == 0 and svc.get("status") == "ACTIVE":
            name = svc["serviceName"]
            #ecs.update_service(cluster=CLUSTER_NAME, service=name, forceNewDeployment=True)
            ecs.update_service(cluster=CLUSTER_NAME, service=name, desiredCount=1, forceNewDeployment=True)
            info(f"Forced new deployment for {name} (was stuck at 0 running tasks)")


def wait_for_services(ecs):
    step("Step 11 — Waiting for all services to reach steady state (~3–5 minutes)")
    force_restart_failing_services(ecs)
    services = ["code-sandbox", "data-agents", "orchestrator"]
    waiter   = ecs.get_waiter("services_stable")
    info(f"Waiting on: {', '.join(services)}")
    try:
        waiter.wait(
            cluster=CLUSTER_NAME,
            services=services,
            WaiterConfig={"Delay": 15, "MaxAttempts": 60},  # 15 min total
        )
    except Exception:
        print("\n  ERROR: One or more services did not reach steady state.")
        diagnose_services(ecs)
        sys.exit(1)
    ok("All services are stable")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def verify_iam(iam, sm) -> bool:
    step("Verifying IAM isolation (read-only)")
    return run_iam_step(iam_verify.run_verification, iam, sm, ACCOUNT_ID, REGION)


def parse_args(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="Deploy the AI agent stack (Option B) to AWS.")
    parser.add_argument(
        "--verify-only", action="store_true",
        help="Only run the read-only IAM verification against the deployed account. "
             "Makes no changes, skips Docker and doesn't need the API keys.",
    )
    return parser.parse_args(argv)


def verify_only(clients) -> int:
    if not ACCOUNT_ID:
        print("ERROR: AWS_ACCOUNT_ID is not set (deploy.env).")
        return 1
    print(f"\n{'='*60}")
    print(f"  AI Agent Option B — IAM verification only (no changes)")
    print(f"  Account: {ACCOUNT_ID}   Region: {REGION}")
    print(f"{'='*60}")
    passed = verify_iam(clients["iam"], clients["sm"])
    print("\n  IAM verification passed." if passed else "\n  IAM verification FAILED.")
    return 0 if passed else 1


def main(argv=None):
    args = parse_args(argv)
    if args.verify_only:
        sys.exit(verify_only(get_clients()))

    validate_env()

    print(f"\n{'='*60}")
    print(f"  AI Agent Option B — AWS Deployment")
    print(f"  Account: {ACCOUNT_ID}   Region: {REGION}")
    print(f"{'='*60}")

    clients = get_clients()

    create_secrets(clients["sm"])
    role_arns = run_iam_step(create_iam_roles, clients["iam"])
    create_log_groups(clients["logs"])
    build_and_push(clients["ecr"])
    register_task_definitions(clients["ecs"])
    net = create_networking(clients["ec2"])
    sgs = create_security_groups(clients["ec2"], net["vpc_id"])
    create_s3_gateway_endpoint(clients["ec2"], net["vpc_id"])
    create_vpc_endpoints(clients["ec2"], net["vpc_id"], net["priv_subnets"], sgs["endpoint"])
    create_cluster(clients["ecs"], clients["iam"])
    _, tg_arn, alb_dns = create_alb(
        clients["elbv2"], clients["ec2"], clients["acm"],
        net["vpc_id"], net["pub_subnets"], sgs["alb"],
    )
    create_services(clients["ecs"], net["priv_subnets"], sgs, tg_arn)
    wait_for_services(clients["ecs"])
    # Only after services are stable on the new execution roles, so rolling back
    # to an older task-definition revision keeps working until this point.
    run_iam_step(remove_legacy_exec_grant, clients["iam"])
    verified = verify_iam(clients["iam"], clients["sm"])

    proto = "https" if CERT_ARN else "http"
    print(f"\n{'='*60}")
    print(f"  Deployment complete!")
    print(f"")
    print(f"  Health check:")
    print(f"    curl {proto}://{alb_dns}/health")
    print(f"")
    print(f"  Send a query:")
    print(f"    curl -X POST {proto}://{alb_dns}/query \\")
    print(f'      -H "Content-Type: application/json" \\')
    print(f'      -d \'{{"query": "What is the stock price of NVDA?", "thread_id": "1"}}\'')
    print(f"")
    print(f"  Re-check IAM isolation at any time:")
    print(f"    python deploy.py --verify-only")
    print(f"{'='*60}\n")

    if not verified:
        print("ERROR: Deployment finished but IAM verification FAILED (see FAIL lines above).\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
