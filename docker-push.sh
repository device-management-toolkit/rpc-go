#!/bin/bash

# Push the release images built in the prepare step.
# Prereleases push only their version tag to Docker Hub.
# Stable releases from main own :latest; 2.x.x has its own publishing config.

set -euo pipefail

version=$1

# Maintenance releases must use the 2.x.x branch's v2-tag publishing config.
if [[ "$version" == 2.* ]]; then
    echo "Refusing to publish a v2 release with the main-branch script." >&2
    exit 1
fi

images=(docker.io/intel/oact-rpc-go docker.io/intel/device-mgmt-toolkit-rpc-go)

if [[ "$version" == *-* ]]; then
    for image in "${images[@]}"; do
        docker push "$image:v$version"
    done

    exit 0
fi

if [[ "${GITHUB_REF_NAME:-}" != main ]]; then
    echo "Only main may publish stable images and the latest tag." >&2
    exit 1
fi

for image in vprodemo.azurecr.io/rpc-go "${images[@]}"; do
    docker push "$image:v$version"
    docker push "$image:latest"
done
