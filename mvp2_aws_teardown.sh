#!/usr/bin/env bash
set -euo pipefail
REGION="us-east-2"
VPC_ID=$(aws ec2 describe-vpcs --region "$REGION" --filters "Name=tag:Name,Values=mvp2-cloud-vpc" --query 'Vpcs[0].VpcId' --output text)
INST_IDS=$(aws ec2 describe-instances --region "$REGION" --filters "Name=vpc-id,Values=$VPC_ID" "Name=instance-state-name,Values=running,pending,stopped" --query 'Reservations[*].Instances[*].InstanceId' --output text)

if [ -n "$INST_IDS" ] && [ "$INST_IDS" != "None" ]; then
    echo "Terminating EC2 instances: $INST_IDS"
    aws ec2 terminate-instances --region "$REGION" --instance-ids $INST_IDS >/dev/null
    aws ec2 wait instance-terminated --region "$REGION" --instance-ids $INST_IDS
fi

for SG in $(aws ec2 describe-security-groups --region "$REGION" --filters "Name=vpc-id,Values=$VPC_ID" --query 'SecurityGroups[?GroupName!=`default`].GroupId' --output text); do
    aws ec2 delete-security-group --region "$REGION" --group-id "$SG"
done

for SUB in $(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$VPC_ID" --query 'Subnets[*].SubnetId' --output text); do
    aws ec2 delete-subnet --region "$REGION" --subnet-id "$SUB"
done

for RTB in $(aws ec2 describe-route-tables --region "$REGION" --filters "Name=vpc-id,Values=$VPC_ID" --query 'RouteTables[?Associations[0].Main!=`true`].RouteTableId' --output text); do
    aws ec2 delete-route-table --region "$REGION" --route-table-id "$RTB"
done

for IGW in $(aws ec2 describe-internet-gateways --region "$REGION" --filters "Name=attachment.vpc-id,Values=$VPC_ID" --query 'InternetGateways[*].InternetGatewayId' --output text); do
    aws ec2 detach-internet-gateway --region "$REGION" --internet-gateway-id "$IGW" --vpc-id "$VPC_ID"
    aws ec2 delete-internet-gateway --region "$REGION" --internet-gateway-id "$IGW"
done

aws ec2 delete-vpc --region "$REGION" --vpc-id "$VPC_ID"
aws ec2 delete-key-pair --region "$REGION" --key-name mvp2-makoi-key >/dev/null 2>&1 || true
echo "✔️ MVP 2 AWS resources cleanly deleted ($0.00 ongoing cost)."
