# IAM Policy Checker

My first IAM project: a simple Python script that reads an AWS IAM policy and
points out permissions that go against the **principle of least privilege**.

I built this while learning about Identity and Access Management (IAM) to
practice reading IAM policies and spotting common security mistakes.

## What it checks

- **Action `"*"`**: the policy allows every action in AWS
- **Service wildcards like `"s3:*"`**: every action in one service
- **Resource `"*"`**: the permissions apply to every resource
- **Principal `"*"`**: anyone can use the role or resource
- **IAM actions without MFA**: managing users should require multi-factor authentication

## How to run it

You only need Python 3. No extra packages.

```bash
python iam_checker.py policies/bad_policy.json
```

Example output:

```text
Checking: policies/bad_policy.json
----------------------------------------
[HIGH] FullAdmin: allows ALL actions (Action is '*')
[MEDIUM] FullAdmin: applies to ALL resources (Resource is '*')
[MEDIUM] AllOfS3: allows every action in a service (s3:*)
[MEDIUM] AllOfS3: applies to ALL resources (Resource is '*')
[LOW] ManageUsers: IAM actions allowed without requiring MFA
----------------------------------------
Found 5 problem(s).
```

The `policies/` folder has three examples to try:

- `bad_policy.json`: too many permissions
- `public_role.json`: a role that anyone could assume
- `good_policy.json`: a least-privilege policy that passes

## What I learned

- How IAM policies are structured (`Effect`, `Action`, `Resource`, `Principal`, `Condition`)
- Why wildcards (`*`) are risky and how to scope permissions to specific resources
- The difference between permission policies and trust policies
- How MFA can be required with the `aws:MultiFactorAuthPresent` condition

## Ideas for next steps

- Check more than one file at once
- Detect privilege-escalation actions like `iam:PassRole`
- Read policies directly from an AWS account using `boto3`
