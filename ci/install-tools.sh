#!/usr/bin/env bash
# Install the exact tool builds CI uses, on Linux x86-64.
#
# Each archive is downloaded from the project's own release page and checked against a
# SHA-256 that is written in this file. The checksums were copied from the checksum
# file each project publishes with the release. If a download does not match, the
# script stops before anything is unpacked.
#
# To update a tool: change its version and its checksum together, in one commit.
#
# usage: ci/install-tools.sh <install-dir>

set -euo pipefail

TERRAFORM_VERSION="1.17.2"
TERRAFORM_SHA256="e6f16b2f0b137ee5729caa8c4e79a3bae4ee261acd198a1fcfa8584a6296605b"

TFLINT_VERSION="0.66.0"
TFLINT_SHA256="22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e"

TRIVY_VERSION="0.76.2"
TRIVY_SHA256="bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"

ACTIONLINT_VERSION="1.7.12"
ACTIONLINT_SHA256="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"

dest="${1:?usage: install-tools.sh <install-dir>}"
mkdir -p "$dest"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# fetch <file name> <url> <expected sha256>
fetch() {
  curl --fail --silent --show-error --location --retry 3 --output "$work/$1" "$2"
  echo "$3  $work/$1" | sha256sum --check --strict -
}

fetch terraform.zip \
  "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
  "$TERRAFORM_SHA256"
unzip -q -o "$work/terraform.zip" terraform -d "$dest"

fetch tflint.zip \
  "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_amd64.zip" \
  "$TFLINT_SHA256"
unzip -q -o "$work/tflint.zip" tflint -d "$dest"

fetch trivy.tar.gz \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
  "$TRIVY_SHA256"
tar -xzf "$work/trivy.tar.gz" -C "$dest" trivy

fetch actionlint.tar.gz \
  "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" \
  "$ACTIONLINT_SHA256"
tar -xzf "$work/actionlint.tar.gz" -C "$dest" actionlint

chmod +x "$dest/terraform" "$dest/tflint" "$dest/trivy" "$dest/actionlint"
echo "Installed into $dest:"
ls -1 "$dest"
