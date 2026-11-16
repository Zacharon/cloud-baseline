terraform {
  # Lower bound: `override_during` in the test mocks needs 1.11. Only 1.17.2 has been run.
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0.0, < 7.0.0"
    }
  }
}
