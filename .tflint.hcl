# TFLint configuration. demo.py passes this file to every TFLint run, locally and in CI.
#
# Only the Terraform-language ruleset that is built into the TFLint binary is used, so
# nothing is downloaded. It checks Terraform hygiene (version constraints, unused
# declarations, naming, documentation). It is not a security scanner: Checkov and Trivy
# do that job.

config {
  # Also lint local modules when they are called from a root configuration.
  call_module_type = "local"
}

plugin "terraform" {
  enabled = true
  preset  = "all"
}
