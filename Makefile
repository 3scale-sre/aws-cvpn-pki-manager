TAG	?= local
IMAGE	?= quay.io/3scale-sre/aws-cvpn-pki-manager
CONTAINER_TOOL ?= podman

.PHONY: help
help:
	@$(MAKE) -pRrq -f $(lastword $(MAKEFILE_LIST)) : 2>/dev/null \
		| awk -v RS= -F: '/^# File/,/^# Finished Make data base/ {if ($$1 !~ "^[#.]") {print $$1}}' \
		| egrep -v -e '^[^[:alnum:]]' -e '^$@$$' | sort


# Digest-pinned compiler and runtime images are owned by the image recipe, which
# is also what the release workflow builds with. The Dockerfile has no defaults.
RECIPE ?= .github/image-recipe.json
BASE_BUILD_ARGS = $(shell jq -r '.images[] | select(.variant == "acpm") | .base_inputs | to_entries[] | "--build-arg \(.key)=\(.value)"' $(RECIPE))

# MULTI-PLATFORM BUILD/PUSH FUNCTIONS
# NOTE IF USING DOCKER (https://docs.docker.com/build/building/multi-platform/#prerequisites):
#   The "classic" image store of the Docker Engine does not support multi-platform images.
#   Switching to the containerd image store ensures that your Docker Engine can push, pull,
#   and build multi-platform images.

# container-build-multiplatform will build a multiarch image using the defined container tool
# $1 - image tag
# $2 - container tool: docker/podman
# $3 - dockerfile path
# $4 - build context path
# $5 - platforms
define container-build-multiplatform
@{\
set -e; \
echo "Building $1 for $5 using $2"; \
if [ "$2" = "docker" ]; then \
	docker buildx build --platform $5 -f $3 $(BASE_BUILD_ARGS) --tag $1 $4; \
elif [ "$2" = "podman" ]; then \
	podman build --platform $5 -f $3 $(BASE_BUILD_ARGS) --manifest $1 $4; \
else \
	echo "unknown container tool $2"; exit -1; \
fi \
}
endef

# container-push-multiplatform will push a multiarch image using the defined container tool
# $1 - image tag
# $2 - container tool: docker/podman
define container-push-multiplatform
@{\
set -e; \
echo "Pushing $1 using $2"; \
if [ "$2" = "docker" ]; then \
	docker push $1; \
elif [ "$2" = "podman" ]; then \
	podman manifest push --all $1; \
else \
	echo "unknown container tool $2"; exit -1; \
fi \
}
endef

# LOCAL PLATFORM BUILD
.PHONY: container-build
container-build:
	$(call container-build-multiplatform,$(IMAGE):$(TAG),$(CONTAINER_TOOL),Dockerfile,.,$(shell go env GOARCH))

.PHONY: container-push
container-push:
	$(call container-push-multiplatform,$(IMAGE):$(TAG),$(CONTAINER_TOOL))

# MULTI-PLATFORM BUILD/PUSH
PLATFORMS ?= linux/arm64,linux/amd64
.PHONY: container-buildx
container-buildx: ## cross-platfrom build
	$(call container-build-multiplatform,$(IMAGE):$(TAG),$(CONTAINER_TOOL),Dockerfile,.,$(PLATFORMS))

.PHONY: container-pushx
container-pushx:
	$(call container-push-multiplatform,$(IMAGE):$(TAG),$(CONTAINER_TOOL))

# Dev Vault server
VAULT_RELEASE = 1.19
TF_CMD := $(CONTAINER_TOOL) run --rm -v $$(pwd):/work -w /work --privileged --network host docker.io/hashicorp/terraform:light
vault-up:
	$(CONTAINER_TOOL) run --cap-add=IPC_LOCK -d --network host --name=dev-vault -e 'VAULT_DEV_ROOT_TOKEN_ID=myroot' docker.io/hashicorp/vault:$(VAULT_RELEASE)
	cd test/tf-dataset1 && \
		$(TF_CMD) init && \
		$(TF_CMD) apply --auto-approve
vault-down:
	-$(CONTAINER_TOOL) rm -f dev-vault >/dev/null 2>&1
	find test/ -type f -name "*.tfstate*" -exec rm -f {} \;

# Dev ACPM servers: one with Vault, and one whose Vault is unreachable, to check
# that /readyz is independent of Vault while /healthz is not.
ACPM_NOVAULT_PORT ?= 8081
acpm-up: container-build
	$(CONTAINER_TOOL) run --network host -d --name=dev-acpm $(IMAGE):$(TAG) \
		--vault-auth-token myroot --client-vpn-endpoint-id "placeholder" --vault-pki-paths pki
	$(CONTAINER_TOOL) run --network host -d --name=dev-acpm-novault $(IMAGE):$(TAG) \
		--vault-addr http://127.0.0.1:1 --port $(ACPM_NOVAULT_PORT) \
		--vault-auth-token myroot --client-vpn-endpoint-id "placeholder" --vault-pki-paths pki
acpm-down:
	-$(CONTAINER_TOOL) rm -f dev-acpm dev-acpm-novault >/dev/null 2>&1

dev-up:
	$(MAKE) dev-down
	$(MAKE) vault-up
	$(MAKE) acpm-up
dev-down: acpm-down vault-down

# Unit tests plus the Vault integration suite (build tag `integration`). The dev
# containers are removed whether or not the suite passes, and a previous run's
# leftovers are removed first, so a rerun always starts from a clean harness.
# The integration suite covers what ACPM does with Vault only; AWS operations
# are not exercised (no AWS endpoint, no emulator).
.PHONY: unit-test integration-test test
unit-test:
	go test ./...

integration-test:
	@set -e; \
	trap '$(MAKE) dev-down' EXIT; \
	$(MAKE) dev-up; \
	go test -tags integration -count=1 -v ./test/integration/...

test: unit-test integration-test
