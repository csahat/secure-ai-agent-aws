# Cost controls

Security isolation is not free. This document records what the isolated architecture costs
to leave running, where that money goes, and the teardown script used to stop the meter
between demos.

---

## Where the money goes

The significant point about this architecture is that **most of its cost is fixed, not
usage-based.** The agents themselves are cheap; the isolation around them is what bills.

| Resource | Approx. monthly | Billed on | Why it exists |
|---|---|---|---|
| NAT Gateway | ~$32 | Hourly + per-GB | Outbound internet for agents in private subnets |
| VPC interface endpoints (×4) | ~$29 | Hourly, per endpoint per AZ | Secrets Manager, ECR API, ECR DKR, CloudWatch Logs |
| Application Load Balancer | ~$16 | Hourly + LCU | Public entrypoint, TLS termination |
| Elastic IP | ~$3.60 | Hourly when allocated | Fixed egress IP for the NAT Gateway |
| S3 Gateway endpoint | $0 | — | Gateway endpoints are free |
| ECS Fargate tasks | Variable | Per vCPU-second and GB-second | The three agent services |
| Secrets Manager | ~$0.40/secret | Per secret per month | Three API keys |

**Idle baseline: roughly $80/month before a single query is served.** Figures are approximate
list prices at time of build; check current pricing for your region.

---

## The trade-off worth naming

The VPC interface endpoints are the interesting line item. They cost ~$29/month, and their
job is to keep Secrets Manager, ECR, and CloudWatch traffic off the public internet — traffic
that would otherwise traverse the NAT Gateway.

That means the choice is not "endpoints or nothing." It is:

- **With endpoints:** ~$29/month fixed, and AWS API traffic never leaves the VPC.
- **Without endpoints:** $0 fixed, but every secret fetch, image pull, and log write becomes
  NAT-processed traffic — billed per GB, and routed over the public internet.

For a demo workload the endpoints are the more expensive option. For a production workload
pulling container images on every deploy, the NAT data-processing charges close the gap fast,
and the security argument (AWS API calls that never touch the internet) is what settles it.

This is the kind of decision worth making explicitly rather than by default. Here the
endpoints were kept, because the entire point of the architecture is that the isolation is
real.

---

## Stopping the meter

`pause.py` tears down every hourly-billed resource while preserving the parts that are free
to keep: the VPC, subnets, security groups, IAM roles, ECR images, secrets, and log groups.

```bash
python pause.py
```

It performs, in order:

1. Scales all three ECS services to zero desired tasks
2. Deletes the Application Load Balancer and its target group
3. Deletes the NAT Gateway
4. Releases the Elastic IP
5. Deletes the four VPC interface endpoints

Re-running `python deploy.py` recreates them. The script is idempotent — it skips anything
that already exists — so redeploying after a pause rebuilds only what was torn down.

**This matters more than it looks.** A demo environment that costs $80/month to leave running
is a demo environment that quietly bills for months after the demo. Building the teardown
script at the same time as the deploy script is the difference between a portfolio project
and a recurring charge.

---

## Verifying nothing is still billing

After a pause, confirm the expensive resources are actually gone. Each command returns empty
when clean:

```bash
# Running Fargate tasks (billed per vCPU-second)
aws ecs list-tasks --cluster ai-agents --desired-status RUNNING \
  --query "taskArns" --output text

# Load balancers (~$16/month each)
aws elbv2 describe-load-balancers \
  --query "LoadBalancers[*].LoadBalancerName" --output text

# NAT Gateways (~$32/month each)
aws ec2 describe-nat-gateways \
  --filter "Name=state,Values=available,pending" \
  --query "NatGateways[*].NatGatewayId" --output text

# VPC endpoints (~$7.20/month each interface endpoint)
aws ec2 describe-vpc-endpoints \
  --filters "Name=vpc-endpoint-state,Values=available,pending" \
  --query "VpcEndpoints[*].VpcEndpointId" --output text

# Elastic IPs (~$3.60/month each, even when unattached)
aws ec2 describe-addresses --query "Addresses[*].PublicIp" --output text
```

For the authoritative number, use Cost Explorer — but note it lags real usage by about
24 hours, so it will not reflect a teardown you performed this morning:

```bash
aws ce get-cost-and-usage \
  --time-period Start=2026-03-01,End=2026-03-15 \
  --granularity MONTHLY \
  --metrics "BlendedCost" \
  --group-by Type=DIMENSION,Key=SERVICE
```
