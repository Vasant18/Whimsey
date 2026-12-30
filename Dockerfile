# syntax=docker/dockerfile:1
#
#   docker build -t whimsey:0.1.0 .          the broker alone (the default)
#   docker build --target demo .             tools and fakes for the compose demo
ARG GO_VERSION=1.27.4
ARG ALPINE_VERSION=3.22
# The base images are named by digest, so a build uses the same layers every time.
# A new digest is a reviewed change: docker buildx imagetools inspect <name>.
ARG GO_DIGEST=sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
ARG ALPINE_DIGEST=sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

FROM golang:${GO_VERSION}-alpine@${GO_DIGEST} AS build
ARG VERSION=v0.1.0
ARG COMMIT=unknown
ARG DATE=unknown
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY policy ./policy
RUN go build -trimpath -buildvcs=false \
	-ldflags "-s -w -buildid= -X main.version=${VERSION#v} -X main.commit=$COMMIT -X main.date=$DATE" \
	-o /out/whimsey ./cmd/whimsey

FROM build AS fakes
RUN go build -trimpath -buildvcs=false -o /out/fakesaas ./cmd/fakesaas

# The login helper runs on the host of an MCP client, so the broker's image does
# not hold it. The demo's tools image does, for the demo's agent.
FROM build AS helper
ARG VERSION=v0.1.0
ARG COMMIT=unknown
ARG DATE=unknown
RUN go build -trimpath -buildvcs=false \
	-ldflags "-s -w -buildid= -X main.version=${VERSION#v} -X main.commit=$COMMIT -X main.date=$DATE" \
	-o /out/whimsey-login ./cmd/whimsey-login

# AgentShield's control plane, at the version contracttest/go.mod pins.
FROM golang:${GO_VERSION}-alpine@${GO_DIGEST} AS shield
WORKDIR /src/contracttest
ENV CGO_ENABLED=0 GOWORK=off
COPY contracttest/go.mod contracttest/go.sum ./
RUN go build -trimpath -ldflags "-s -w -X main.version=0.1.2" -o /out/ \
	github.com/Vasant18/veil/controlplane/cmd/veilcp github.com/Vasant18/veil/controlplane/cmd/veilctl

FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST} AS demo
RUN apk add --no-cache curl jq openssl
COPY --from=shield /out/veilcp /out/veilctl /usr/local/bin/
COPY --from=fakes /out/fakesaas /usr/local/bin/
COPY --from=helper /out/whimsey-login /usr/local/bin/
COPY --chmod=755 examples/demo/bin/ /usr/local/bin/
# A new volume takes the owner of the folder it is mounted on.
RUN for d in /demo/whimsey /demo/shield /demo/fake-github /demo/fake-slack /demo/fake-google \
		/demo/fake-microsoft /demo/fake-atlassian /demo/operator /demo/agent /demo/helper \
		/var/lib/veilcp /etc/veilcp /etc/fake /etc/operator /etc/agent /etc/helper; do \
		install -d -o 65532 -g 65532 -m 700 "$d"; done
USER 65532:65532

FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST} AS whimsey
COPY --from=build /out/whimsey /usr/local/bin/whimsey
COPY policy/whimsey.toml /usr/share/whimsey/policy.toml
RUN install -d -o 65532 -g 65532 -m 700 /var/lib/whimsey /etc/whimsey
USER 65532:65532
ENV WHIMSEY_CONFIG=/etc/whimsey/whimsey.toml
ENTRYPOINT ["whimsey"]
CMD ["serve"]
