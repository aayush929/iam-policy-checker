# IAM Policy Checker
# A simple script that reads an AWS IAM policy (JSON) and warns about
# permissions that break the "least privilege" rule.
#
# Usage: python iam_checker.py policies/bad_policy.json

import json
import sys


def load_policy(file_path):
    with open(file_path) as f:
        return json.load(f)


def to_list(value):
    # In IAM policies, Action and Resource can be a single string or a list.
    # This makes sure we always work with a list.
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return value


def check_statement(statement):
    warnings = []

    # We only care about statements that ALLOW something
    if statement.get("Effect") != "Allow":
        return warnings

    name = statement.get("Sid", "No Sid")
    actions = to_list(statement.get("Action"))
    resources = to_list(statement.get("Resource"))

    # Check 1: Action "*" means every action in every AWS service
    if "*" in actions:
        warnings.append(f"[HIGH] {name}: allows ALL actions (Action is '*')")

    # Check 2: something like "s3:*" means every action in one service
    for action in actions:
        if action != "*" and action.endswith(":*"):
            warnings.append(f"[MEDIUM] {name}: allows every action in a service ({action})")

    # Check 3: Resource "*" means it applies to every resource
    if "*" in resources:
        warnings.append(f"[MEDIUM] {name}: applies to ALL resources (Resource is '*')")

    # Check 4: Principal "*" means anyone can use this (common in trust policies)
    principal = statement.get("Principal")
    if principal == "*" or (isinstance(principal, dict) and "*" in to_list(principal.get("AWS"))):
        warnings.append(f"[HIGH] {name}: anyone can use this (Principal is '*')")

    # Check 5: IAM actions should require MFA
    has_iam_action = any(action.lower().startswith("iam:") for action in actions)
    has_mfa = "aws:MultiFactorAuthPresent" in json.dumps(statement.get("Condition", {}))
    if has_iam_action and not has_mfa:
        warnings.append(f"[LOW] {name}: IAM actions allowed without requiring MFA")

    return warnings


def check_policy(policy):
    statements = policy.get("Statement", [])
    # A policy can have one statement (a dict) or many (a list)
    if isinstance(statements, dict):
        statements = [statements]

    all_warnings = []
    for statement in statements:
        all_warnings.extend(check_statement(statement))
    return all_warnings


def main():
    if len(sys.argv) < 2:
        print("Usage: python iam_checker.py <policy.json>")
        sys.exit(1)

    file_path = sys.argv[1]
    policy = load_policy(file_path)
    warnings = check_policy(policy)

    print(f"Checking: {file_path}")
    print("-" * 40)
    if not warnings:
        print("No problems found. This policy follows least privilege!")
    else:
        for warning in warnings:
            print(warning)
        print("-" * 40)
        print(f"Found {len(warnings)} problem(s).")


if __name__ == "__main__":
    main()
