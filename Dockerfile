# check=skip=InvalidDefaultArgInFrom
# Base images are digest-pinned inputs owned by .github/image-recipe.json
# (images[].base_inputs), which the release workflow and `make container-build*`
# pass as build arguments. They intentionally have no default here, so an
# unpinned build fails instead of silently using a floating tag.
ARG BUILDER_IMAGE
ARG RUNTIME_IMAGE

FROM --platform=$BUILDPLATFORM ${BUILDER_IMAGE} AS builder
ARG TARGETOS
ARG TARGETARCH

WORKDIR /app/
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY pkg pkg
RUN CGO_ENABLED=0 GO111MODULE=on GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -a -o aws-cvpn-pki-manager cmd/main.go

FROM ${RUNTIME_IMAGE}
WORKDIR /app/
COPY --from=builder /app/aws-cvpn-pki-manager /app/aws-cvpn-pki-manager
USER 65532:65532

EXPOSE 8080
ENTRYPOINT [ "/app/aws-cvpn-pki-manager", "server" ]
