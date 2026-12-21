#!/bin/bash
# Generate a simple SBOM for z_jail
set -euo pipefail
echo "{
  \"bomFormat\": \"CycloneDX\",
  \"specVersion\": \"1.5\",
  \"version\": 1,
  \"dependencies\": []
}"
