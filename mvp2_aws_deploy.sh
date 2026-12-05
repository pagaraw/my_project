#!/usr/bin/env bash
set -euo pipefail

REGION="us-east-2"
MY_IP="$(curl -s https://amazonaws.com)/32"
KEY_NAME="mvp2-makoi-key"

echo "=== 1. Importing SSH Keypair ==="
aws ec2 delete-key-pair --region "$REGION" --key-name "$KEY_NAME" >/dev/null 2>&1 || true
aws ec2 import-key-pair --region "$REGION" --key-name "$KEY_NAME" \
  --public-key-material "fileb://$HOME/.ssh/id_ed25519.pub" >/dev/null

echo "=== 2. Creating Custom VPC & Networking ==="
VPC_ID=$(aws ec2 create-vpc --region "$REGION" --cidr-block 10.10.0.0/16 \
  --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=mvp2-cloud-vpc}]' \
  --query 'Vpc.VpcId' --output text)
aws ec2 modify-vpc-attribute --region "$REGION" --vpc-id "$VPC_ID" --enable-dns-hostnames '{"Value":true}'

IGW_ID=$(aws ec2 create-internet-gateway --region "$REGION" \
  --tag-specifications 'ResourceType=internet-gateway,Tags=[{Key=Name,Value=mvp2-igw}]' \
  --query 'InternetGateway.InternetGatewayId' --output text)
aws ec2 attach-internet-gateway --region "$REGION" --vpc-id "$VPC_ID" --internet-gateway-id "$IGW_ID"

SUBNET_ID=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$VPC_ID" --cidr-block 10.10.1.0/24 \
  --tag-specifications 'ResourceType=subnet,Tags=[{Key=Name,Value=mvp2-public-subnet}]' \
  --query 'Subnet.SubnetId' --output text)
aws ec2 modify-subnet-attribute --region "$REGION" --subnet-id "$SUBNET_ID" --map-public-ip-on-launch

RTB_ID=$(aws ec2 create-route-table --region "$REGION" --vpc-id "$VPC_ID" \
  --tag-specifications 'ResourceType=route-table,Tags=[{Key=Name,Value=mvp2-public-rtb}]' \
  --query 'RouteTable.RouteTableId' --output text)
aws ec2 create-route --region "$REGION" --route-table-id "$RTB_ID" --destination-cidr-block 0.0.0.0/0 --gateway-id "$IGW_ID" >/dev/null
aws ec2 associate-route-table --region "$REGION" --subnet-id "$SUBNET_ID" --route-table-id "$RTB_ID" >/dev/null

echo "=== 3. Creating Hardened Security Group (SSH restricted to $MY_IP) ==="
SG_ID=$(aws ec2 create-security-group --region "$REGION" --group-name mvp2-ssh-sg \
  --description "MVP2 SSH access restricted to Makoi IP" --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" \
  --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null

echo "=== 4. Launching Free-Tier t3.micro Ubuntu 24.04 LTS ==="
AMI_ID=$(aws ssm get-parameter --region "$REGION" \
  --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  --query 'Parameter.Value' --output text)

INSTANCE_ID=$(aws ec2 run-instances --region "$REGION" \
  --image-id "$AMI_ID" --instance-type t3.micro --key-name "$KEY_NAME" \
  --subnet-id "$SUBNET_ID" --security-group-ids "$SG_ID" \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=mvp2-cloud-center}]' \
  --query 'Instances[0].InstanceId' --output text)

echo "Waiting for instance $INSTANCE_ID to enter 'running' state..."
aws ec2 wait instance-running --region "$REGION" --instance-ids "$INSTANCE_ID"

PUBLIC_IP=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$INSTANCE_ID" \
  --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)

cat << STATE > "$HOME/my_project/mvp2_aws_state.env"
REGION=$REGION
VPC_ID=$VPC_ID
IGW_ID=$IGW_ID
SUBNET_ID=$SUBNET_ID
RTB_ID=$RTB_ID
SG_ID=$SG_ID
INSTANCE_ID=$INSTANCE_ID
PUBLIC_IP=$PUBLIC_IP
KEY_NAME=$KEY_NAME
STATE

mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
touch "$HOME/.ssh/config" && chmod 600 "$HOME/.ssh/config"
sed -i '/^Host aws-center$/,/^$/d' "$HOME/.ssh/config"
cat << SSHCFG >> "$HOME/.ssh/config"
Host aws-center
    HostName $PUBLIC_IP
    User ubuntu
    IdentityFile ~/.ssh/id_ed25519
    StrictHostKeyChecking accept-new

SSHCFG

echo "========================================="
echo "✔️ MVP 2 AWS INFRASTRUCTURE DEPLOYED"
echo "VPC ID      : $VPC_ID (10.10.0.0/16)"
echo "Instance ID : $INSTANCE_ID (t3.micro)"
echo "Public IP   : $PUBLIC_IP"
echo "SSH Alias   : ssh aws-center"
echo "========================================="
