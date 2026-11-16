# Proves that the insecure example cannot be applied.
#
# The AWS provider is mocked, so this simulated apply needs no credentials, contacts no
# cloud API and creates nothing. It is the only `command = apply` run in the repository,
# and it exists to show an apply being refused.

mock_provider "aws" {}

run "plan_succeeds_so_the_gate_can_scan_it" {
  command = plan
}

run "apply_is_refused_by_the_guard" {
  command = apply

  expect_failures = [terraform_data.apply_guard]
}
