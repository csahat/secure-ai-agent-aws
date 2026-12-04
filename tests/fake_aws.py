"""
In-memory stand-ins for the boto3 IAM and Secrets Manager clients.

They implement only the calls deploy.py and iam_verify.py make, keep state so
convergence can be tested over several runs, and record every call in .calls.
"""

import copy
import datetime
import json

from botocore.exceptions import ClientError

MUTATING_PREFIXES = ("create", "put", "update", "delete", "attach", "detach")


def client_error(code: str, message: str = "", op: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message or code}}, op)


def _doc(document):
    return json.loads(document) if isinstance(document, str) else copy.deepcopy(document)


class FakeIAM:
    def __init__(self, account: str = "111122223333"):
        self.account = account
        self.calls = []                 # [(method_name, kwargs)]
        self.roles = {}                 # name -> {"trust", "boundary", "inline": {}, "attached": []}
        self.policies = {}              # arn -> {"versions": [{"id","doc","default","created"}], "next": int}
        self.simulate = None            # callable(kwargs) -> EvalDecision, for simulate_principal_policy
        self.deny_actions = set()       # method names that raise AccessDenied
        self._clock = 0

    # ── helpers ──────────────────────────────────────────────────────────────
    def _rec(self, name, kwargs):
        self.calls.append((name, kwargs))
        if name in self.deny_actions:
            raise client_error(
                "AccessDenied",
                f"User: arn:aws:iam::{self.account}:user/deployer is not authorized to perform: "
                f"iam:{''.join(p.title() for p in name.split('_'))}",
                name,
            )

    def _role(self, name):
        if name not in self.roles:
            raise client_error("NoSuchEntity", f"The role with name {name} cannot be found.")
        return self.roles[name]

    def _tick(self):
        self._clock += 1
        return datetime.datetime(2026, 1, 1) + datetime.timedelta(minutes=self._clock)

    def mutating_calls(self):
        return [c for c in self.calls if c[0].startswith(MUTATING_PREFIXES)]

    def add_role(self, name, trust, boundary=None, inline=None, attached=None):
        """Seed a role directly (no call recorded)."""
        self.roles[name] = {
            "trust": _doc(trust),
            "boundary": boundary,
            "inline": {k: _doc(v) for k, v in (inline or {}).items()},
            "attached": list(attached or []),
        }

    # ── roles ────────────────────────────────────────────────────────────────
    def get_role(self, RoleName):
        self._rec("get_role", {"RoleName": RoleName})
        r = self._role(RoleName)
        role = {
            "RoleName": RoleName,
            "Arn": f"arn:aws:iam::{self.account}:role/{RoleName}",
            "AssumeRolePolicyDocument": copy.deepcopy(r["trust"]),
        }
        if r["boundary"]:
            role["PermissionsBoundary"] = {
                "PermissionsBoundaryType": "Policy",
                "PermissionsBoundaryArn": r["boundary"],
            }
        return {"Role": role}

    def create_role(self, RoleName, AssumeRolePolicyDocument, **kw):
        self._rec("create_role", {"RoleName": RoleName, **kw})
        if RoleName in self.roles:
            raise client_error("EntityAlreadyExists")
        self.roles[RoleName] = {
            "trust": _doc(AssumeRolePolicyDocument),
            "boundary": kw.get("PermissionsBoundary"),
            "inline": {},
            "attached": [],
        }
        return {"Role": {"RoleName": RoleName, "Arn": f"arn:aws:iam::{self.account}:role/{RoleName}"}}

    def update_assume_role_policy(self, RoleName, PolicyDocument):
        self._rec("update_assume_role_policy", {"RoleName": RoleName})
        self._role(RoleName)["trust"] = _doc(PolicyDocument)
        return {}

    def put_role_permissions_boundary(self, RoleName, PermissionsBoundary):
        self._rec("put_role_permissions_boundary", {"RoleName": RoleName, "PermissionsBoundary": PermissionsBoundary})
        self._role(RoleName)["boundary"] = PermissionsBoundary
        return {}

    def list_role_policies(self, RoleName, **kw):
        self._rec("list_role_policies", {"RoleName": RoleName})
        return {"PolicyNames": sorted(self._role(RoleName)["inline"]), "IsTruncated": False}

    def get_role_policy(self, RoleName, PolicyName):
        self._rec("get_role_policy", {"RoleName": RoleName, "PolicyName": PolicyName})
        inline = self._role(RoleName)["inline"]
        if PolicyName not in inline:
            raise client_error("NoSuchEntity", f"The role policy with name {PolicyName} cannot be found.")
        return {"RoleName": RoleName, "PolicyName": PolicyName, "PolicyDocument": copy.deepcopy(inline[PolicyName])}

    def put_role_policy(self, RoleName, PolicyName, PolicyDocument):
        self._rec("put_role_policy", {"RoleName": RoleName, "PolicyName": PolicyName})
        self._role(RoleName)["inline"][PolicyName] = _doc(PolicyDocument)
        return {}

    def delete_role_policy(self, RoleName, PolicyName):
        self._rec("delete_role_policy", {"RoleName": RoleName, "PolicyName": PolicyName})
        inline = self._role(RoleName)["inline"]
        if PolicyName not in inline:
            raise client_error("NoSuchEntity", f"The role policy with name {PolicyName} cannot be found.")
        del inline[PolicyName]
        return {}

    def list_attached_role_policies(self, RoleName, **kw):
        self._rec("list_attached_role_policies", {"RoleName": RoleName})
        return {
            "AttachedPolicies": [
                {"PolicyName": arn.rsplit("/", 1)[-1], "PolicyArn": arn}
                for arn in self._role(RoleName)["attached"]
            ],
            "IsTruncated": False,
        }

    # ── managed policies ─────────────────────────────────────────────────────
    def _policy(self, arn):
        if arn not in self.policies:
            raise client_error("NoSuchEntity", f"Policy {arn} was not found.")
        return self.policies[arn]

    def add_policy(self, name, versions):
        """Seed a managed policy. versions: list of docs; the last one is default."""
        arn = f"arn:aws:iam::{self.account}:policy/{name}"
        p = {"versions": [], "next": 1}
        for i, d in enumerate(versions):
            p["versions"].append({"id": f"v{p['next']}", "doc": d, "default": i == len(versions) - 1,
                                  "created": self._tick()})
            p["next"] += 1
        self.policies[arn] = p
        return arn

    def get_policy(self, PolicyArn):
        self._rec("get_policy", {"PolicyArn": PolicyArn})
        p = self._policy(PolicyArn)
        default = next(v for v in p["versions"] if v["default"])
        return {"Policy": {"Arn": PolicyArn, "DefaultVersionId": default["id"]}}

    def create_policy(self, PolicyName, PolicyDocument, **kw):
        self._rec("create_policy", {"PolicyName": PolicyName})
        arn = f"arn:aws:iam::{self.account}:policy/{PolicyName}"
        if arn in self.policies:
            raise client_error("EntityAlreadyExists")
        self.policies[arn] = {
            "versions": [{"id": "v1", "doc": _doc(PolicyDocument), "default": True, "created": self._tick()}],
            "next": 2,
        }
        return {"Policy": {"Arn": arn, "DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn, VersionId):
        self._rec("get_policy_version", {"PolicyArn": PolicyArn, "VersionId": VersionId})
        p = self._policy(PolicyArn)
        v = next((v for v in p["versions"] if v["id"] == VersionId), None)
        if v is None:
            raise client_error("NoSuchEntity")
        doc = v["doc"]
        return {"PolicyVersion": {"Document": copy.deepcopy(doc) if isinstance(doc, dict) else doc,
                                  "VersionId": VersionId, "IsDefaultVersion": v["default"]}}

    def list_policy_versions(self, PolicyArn, **kw):
        self._rec("list_policy_versions", {"PolicyArn": PolicyArn})
        p = self._policy(PolicyArn)
        return {"Versions": [
            {"VersionId": v["id"], "IsDefaultVersion": v["default"], "CreateDate": v["created"]}
            for v in p["versions"]
        ], "IsTruncated": False}

    def create_policy_version(self, PolicyArn, PolicyDocument, SetAsDefault=False):
        self._rec("create_policy_version", {"PolicyArn": PolicyArn, "SetAsDefault": SetAsDefault})
        p = self._policy(PolicyArn)
        if len(p["versions"]) >= 5:
            raise client_error("LimitExceeded", "A managed policy can have up to 5 versions.")
        if SetAsDefault:
            for v in p["versions"]:
                v["default"] = False
        vid = f"v{p['next']}"
        p["next"] += 1
        p["versions"].append({"id": vid, "doc": _doc(PolicyDocument), "default": SetAsDefault,
                              "created": self._tick()})
        return {"PolicyVersion": {"VersionId": vid}}

    def delete_policy_version(self, PolicyArn, VersionId):
        self._rec("delete_policy_version", {"PolicyArn": PolicyArn, "VersionId": VersionId})
        p = self._policy(PolicyArn)
        v = next(v for v in p["versions"] if v["id"] == VersionId)
        if v["default"]:
            raise client_error("DeleteConflict")
        p["versions"].remove(v)
        return {}

    # ── simulator ────────────────────────────────────────────────────────────
    def simulate_principal_policy(self, **kw):
        self._rec("simulate_principal_policy", kw)
        decision = self.simulate(kw) if self.simulate else "implicitDeny"
        return {"EvaluationResults": [{
            "EvalActionName": kw["ActionNames"][0],
            "EvalResourceName": kw.get("ResourceArns", ["*"])[0],
            "EvalDecision": decision,
        }], "IsTruncated": False}

    def simulate_custom_policy(self, **kw):
        self._rec("simulate_custom_policy", kw)
        decision = self.simulate(kw) if self.simulate else "implicitDeny"
        return {"EvaluationResults": [{
            "EvalActionName": kw["ActionNames"][0],
            "EvalResourceName": kw.get("ResourceArns", ["*"])[0],
            "EvalDecision": decision,
        }], "IsTruncated": False}


class FakeSecretsManager:
    def __init__(self, account="111122223333", region="us-east-1", names=None):
        self.calls = []
        self.arns = {
            n: f"arn:aws:secretsmanager:{region}:{account}:secret:{n}-Ab12Cd"
            for n in (names or [])
        }

    def describe_secret(self, SecretId):
        self.calls.append(("describe_secret", {"SecretId": SecretId}))
        if SecretId not in self.arns:
            raise client_error("ResourceNotFoundException", f"Secret {SecretId} not found")
        return {"ARN": self.arns[SecretId], "Name": SecretId}


class FakeECS:
    def __init__(self):
        self.calls = []

    def register_task_definition(self, **kw):
        self.calls.append(("register_task_definition", kw))
        return {"taskDefinition": {"family": kw["family"], "revision": 1}}
