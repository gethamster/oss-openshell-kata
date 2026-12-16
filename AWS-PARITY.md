# Hosted AWS parity

This comparison covers Kata main at `a852542` and the AWS branch at `c44190b`.
Both fixes since the split apply to EKS. The credentials step receives the
operator’s guest network CIDR, and idle connections no longer delay new guard
handshakes. The AWS branch keeps the exact VPC CNI neighbor check before boot.
With `aws_vpc_cni` enabled, DNS answers wholly covered by permanent deny ranges no longer shorten inventory
freshness. Empty or partly covered answers still expire on their DNS deadlines.

## Remaining differences

No main-only cloud behavior was found in this adapter. EKS uses the same
[hosted profile](docs/HOSTED.md) for workspace identity, credential mediation
and sandbox billing. Other services own OpenAI-compatible endpoints, Bedrock
and Vertex routing, the workspace credential relay and invoice recovery.
Infrastructure supplies the guest network range, ECR images and KMS-encrypted
storage. S3 access also sits outside Kata.

## Checks that need AWS access

- On a guarded EKS node, verify the exact CNI peer and route before boot,
  neighbor removal on teardown and inventory expiry with short-lived DNS.
  Confirm guest root cannot reach node or metadata addresses.
- Start a sandbox from the approved ECR image. Verify credential refresh and
  revocation through the relay, workspace isolation and guard handshakes under
  idle load. Restart with retained EBS storage, then delete and confirm billing
  settles once for that generation.
