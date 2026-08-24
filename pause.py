#!/usr/bin/env python3
"""
pause.py — Pauses the AI Agent AWS environment to stop billing.
Scales ECS to 0, deletes ALB, NAT Gateway, EIP, and VPC Endpoints.
"""

import os
import time
from pathlib import Path

from dotenv import load_dotenv
import boto3
from botocore.exceptions import ClientError

# Load deploy.env automatically
_env_file = Path(__file__).parent / "deploy.env"
if _env_file.exists():
    load_dotenv(_env_file, override=False)

REGION = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
CLUSTER_NAME = "ai-agents"

def step(title: str):
    print(f"\n{'─'*60}\n{title}\n{'─'*60}")

def ok(msg: str):
    print(f" ✓ {msg}")

def info(msg: str):
    print(f" → {msg}")

def get_clients():
    session = boto3.Session(region_name=REGION)
    return {
        "ecs": session.client("ecs"),
        "ec2": session.client("ec2"),
        "elbv2": session.client("elbv2"),
    }

def pause_ecs(ecs):
    step("Step 1 — Deleting ECS services (will be recreated by deploy.py)")
    services = ["code-sandbox", "data-agents", "orchestrator"]
    for svc in services:
        try:
            ecs.update_service(cluster=CLUSTER_NAME, service=svc, desiredCount=0)
            ecs.delete_service(cluster=CLUSTER_NAME, service=svc)
            ok(f"Deleted service '{svc}'")
        except ClientError as e:
            if "ServiceNotFound" in str(e) or "ServiceNotFoundException" in str(e):
                info(f"Service {svc} not found — skipping")
            else:
                info(f"Could not delete {svc}: {e}")

def delete_alb(elbv2):
    step("Step 2 — Deleting ALB and Target Group")
    # 1. Delete Application Load Balancer
    try:
        resp = elbv2.describe_load_balancers(Names=["ai-agents-alb"])
        alb_arn = resp["LoadBalancers"][0]["LoadBalancerArn"]
        info(f"Deleting ALB ai-agents-alb...")
        elbv2.delete_load_balancer(LoadBalancerArn=alb_arn)
        
        info("Waiting for ALB to finish deleting...")
        waiter = elbv2.get_waiter('load_balancers_deleted')
        waiter.wait(LoadBalancerArns=[alb_arn])
        ok("ALB deleted")
    except ClientError as e:
        if "LoadBalancerNotFound" in str(e):
            ok("ALB already deleted — skipping")
        else:
            raise

    # 2. Delete Target Group (may need retries while listener references clear)
    try:
        resp = elbv2.describe_target_groups(Names=["ai-agents-orch-tg"])
        tg_arn = resp["TargetGroups"][0]["TargetGroupArn"]
        for attempt in range(6):
            try:
                elbv2.delete_target_group(TargetGroupArn=tg_arn)
                ok("Target group deleted")
                break
            except ClientError as e:
                if "ResourceInUse" in str(e) and attempt < 5:
                    info(f"Target group still in use — retrying in 10s ({attempt + 1}/6)")
                    time.sleep(10)
                else:
                    raise
    except ClientError as e:
        if "TargetGroupNotFound" in str(e):
            ok("Target group already deleted — skipping")
        else:
            raise

def delete_nat_and_eip(ec2):
    step("Step 3 — Deleting NAT Gateway & Releasing Elastic IP")
    
    vpcs = ec2.describe_vpcs(Filters=[{'Name': 'tag:Name', 'Values': ['ai-agents-vpc']}])
    if not vpcs['Vpcs']:
        info("VPC not found — skipping")
        return
    vpc_id = vpcs['Vpcs'][0]['VpcId']

    # 1. Delete NAT Gateway
    nats = ec2.describe_nat_gateways(Filters=[
        {'Name': 'vpc-id', 'Values': [vpc_id]},
        {'Name': 'state', 'Values': ['available', 'pending', 'failed']}
    ])
    
    nat_ids = [n['NatGatewayId'] for n in nats['NatGateways']]
    if nat_ids:
        for nid in nat_ids:
            info(f"Deleting NAT Gateway {nid}...")
            ec2.delete_nat_gateway(NatGatewayId=nid)
        
        info("Waiting for NAT Gateway to fully delete (takes ~3 minutes)...")
        waiter = ec2.get_waiter('nat_gateway_deleted')
        waiter.wait(NatGatewayIds=nat_ids)
        ok("NAT Gateway deleted")
    else:
        ok("No active NAT Gateways found — skipping")

    # 2. Release Elastic IP
    eips = ec2.describe_addresses(Filters=[{'Name': 'tag:Name', 'Values': ['ai-agents-eip']}])
    for eip in eips['Addresses']:
        if 'AllocationId' in eip:
            info(f"Releasing Elastic IP {eip['PublicIp']}...")
            # We retry a few times because NAT ENIs sometimes take a few extra seconds to detach
            for attempt in range(6):
                try:
                    ec2.release_address(AllocationId=eip['AllocationId'])
                    ok(f"Elastic IP {eip['PublicIp']} released")
                    break
                except ClientError as e:
                    if "AuthFailure" in str(e) or "InUse" in str(e):
                        time.sleep(10)
                    else:
                        raise
    if not eips['Addresses']:
        ok("No Elastic IPs found to release — skipping")

def delete_vpc_endpoints(ec2):
    step("Step 4 — Deleting VPC Interface Endpoints")
    vpcs = ec2.describe_vpcs(Filters=[{'Name': 'tag:Name', 'Values': ['ai-agents-vpc']}])
    if not vpcs['Vpcs']:
        return
    vpc_id = vpcs['Vpcs'][0]['VpcId']

    eps = ec2.describe_vpc_endpoints(Filters=[{'Name': 'vpc-id', 'Values': [vpc_id]}])
    ep_ids = [ep['VpcEndpointId'] for ep in eps['VpcEndpoints'] if ep['State'] != 'deleted']
    
    if ep_ids:
        info(f"Deleting {len(ep_ids)} VPC endpoint(s)...")
        ec2.delete_vpc_endpoints(VpcEndpointIds=ep_ids)
        ok("VPC Endpoints deleted")
    else:
        ok("No active VPC endpoints found — skipping")

def main():
    print(f"\n{'='*60}")
    print(f" AI Agent Environment — PAUSE SCRIPT")
    print(f" Region: {REGION}")
    print(f"{'='*60}")

    clients = get_clients()
    
    pause_ecs(clients["ecs"])
    delete_alb(clients["elbv2"])
    delete_nat_and_eip(clients["ec2"])
    delete_vpc_endpoints(clients["ec2"])
    
    print(f"\n{'='*60}")
    print(f" Pause complete! AWS billing is minimized.")
    print(f" To spin back up next time, run: python deploy.py")
    print(f"{'='*60}\n")

if __name__ == "__main__":
    main()
