GO       ?= go
FUZZTIME ?= 10s

# Release builds. The same commit and SOURCE_DATE_EPOCH give the same bytes.
VERSION           ?= v0.1.0
COMMIT            ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell test -z "$$(git status --porcelain 2>/dev/null)" || echo -dirty)
# The full commit of a clean tree, for the SBOMs and the provenance. Empty if the tree has changes.
RELEASE_COMMIT    ?= $(shell test -z "$$(git status --porcelain 2>/dev/null)" && git rev-parse HEAD 2>/dev/null)
# The tag a release is built from, for the provenance. Empty for a build from a commit.
TAG               ?=
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 1)
DATE               = $(shell date -u -r $(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS            = -s -w -buildid= -X main.version=$(VERSION:v%=%) -X main.commit=$(COMMIT) -X main.date=$(DATE)
PLATFORMS         := darwin-amd64 darwin-arm64 linux-amd64 linux-arm64
# The programs of each release archive: the broker, and the login helper that runs beside an MCP client.
PROGRAMS          := whimsey whimsey-login
DIST              ?= dist
IMAGE_NAME        ?= ghcr.io/vasant18/whimsey
IMAGE_PLATFORMS   ?= linux-amd64 linux-arm64

.PHONY: check fmt vet test contract e2e attack fuzz build dist image reproducible verify-release clean-tree docker demo demo-down

check: fmt vet test

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 -timeout 40m ./...

# contracttest is a module of its own, with a real AgentShield control plane. A
# workspace made for the run joins it to this tree. The cd takes the same path as
# CURDIR, which differs from the shell's own behind a link such as /tmp.
contract:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
		GOWORK="$$dir/go.work" $(GO) work init "$(CURDIR)" "$(CURDIR)/contracttest"; \
		cd "$(CURDIR)/contracttest"; GOWORK="$$dir/go.work" $(GO) vet ./...; \
		GOWORK="$$dir/go.work" $(GO) test -race -count=1 -timeout 40m ./...

# The built programs against a real control plane and the fake GitHub, over TLS,
# on the ports in RUNNING.md.
e2e:
	./scripts/e2e.sh

# A hostile agent, provider and disk against the built broker, on the ports in
# RUNNING.md. ATTACK passes flags, such as ATTACK="--scenario browser".
attack:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
		$(GO) build -o "$$dir/" ./cmd/whimsey ./cmd/whimsey-login ./cmd/whimsey-attack github.com/Vasant18/krypt/cmd/krypt; \
		(cd "$(CURDIR)/contracttest" && GOWORK=off $(GO) build -o "$$dir/" \
			github.com/Vasant18/veil/controlplane/cmd/veilcp github.com/Vasant18/veil/controlplane/cmd/veilctl); \
		"$$dir/whimsey-attack" $(ATTACK)

# go test runs one fuzz target per invocation.
fuzz:
	@set -e; pkgs=$$($(GO) list ./...); for pkg in $$pkgs; do \
		list=$$($(GO) test -list '^Fuzz' $$pkg); \
		for target in $$(echo "$$list" | grep '^Fuzz' || true); do \
			echo "fuzz $$pkg $$target ($(FUZZTIME))"; \
			$(GO) test -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) $$pkg; \
		done; \
	done

build:
	CGO_ENABLED=0 $(GO) build -trimpath ./...
	@set -e; for c in $(PROGRAMS); do \
		CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o bin/$$c ./cmd/$$c; \
	done

dist:
	rm -rf $(DIST)/bin $(DIST)/oci $(DIST)/whimsey-*.tar.gz $(DIST)/whimsey-*.cdx.json $(DIST)/whimsey-*.intoto.json $(DIST)/SHA256SUMS
	@set -e; for p in $(PLATFORMS); do \
		echo "build $$p"; \
		for c in $(PROGRAMS); do \
			CGO_ENABLED=0 GOOS=$${p%-*} GOARCH=$${p#*-} GOFLAGS=-mod=readonly \
				$(GO) build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o $(DIST)/bin/$$p/$$c ./cmd/$$c; \
		done; \
	done
	$(GO) run ./scripts/dist -version $(VERSION) -epoch $(SOURCE_DATE_EPOCH) -bin $(DIST)/bin -out $(DIST)
	@if echo "$(RELEASE_COMMIT)" | grep -Eq '^[0-9a-f]{40}$$'; then \
		$(GO) run ./scripts/attest generate -root . -dir $(DIST) -version $(VERSION) -tag '$(TAG)' -commit $(RELEASE_COMMIT) -epoch $(SOURCE_DATE_EPOCH); \
	else echo "no SBOM or provenance: the tree has local changes or no commit"; fi

# The image of each platform as an OCI file whose files carry the commit time,
# and a statement that names it by digest. It needs docker buildx and the
# result of make dist. The build pulls the base images and the Go modules.
image:
	@set -e; mkdir -p $(DIST)/oci; for p in $(IMAGE_PLATFORMS); do \
		docker buildx build --no-cache --target whimsey --platform linux/$${p#*-} --provenance=false --sbom=false \
			--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
			--build-arg SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) \
			--output type=oci,dest=$(DIST)/oci/$$p.tar,rewrite-timestamp=true .; \
		$(GO) run ./scripts/attest image -root . -dir $(DIST) -oci $(DIST)/oci/$$p.tar -name '$(IMAGE_NAME)'; \
	done

# The second build is from a fresh clone with an empty build cache, so nothing
# from the first build is reused.
reproducible: clean-tree dist
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
		git clone --quiet --no-local . "$$tmp/src"; \
		GOCACHE="$$tmp/cache" $(MAKE) -C "$$tmp/src" dist VERSION=$(VERSION) TAG='$(TAG)' SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) DIST=dist; \
		for f in $(DIST)/SHA256SUMS $(DIST)/*.tar.gz $(DIST)/*.cdx.json $(DIST)/whimsey-$(VERSION).intoto.json; do cmp "$$f" "$$tmp/src/dist/$${f##*/}"; done; \
		echo "reproducible: two builds are byte for byte equal"

# Rebuilds a release from REF (the tag, or a commit) in a clean checkout and
# compares it with the files in RELEASE: archives, SBOMs and provenance.
REF     ?= $(TAG)
RELEASE ?= $(DIST)

verify-release:
	@test -n "$(REF)" || { echo "usage: make verify-release REF=v1.0.0 [RELEASE=dist]"; exit 2; }
	GO='$(GO)' ./scripts/verify-release.sh '$(REF)' '$(RELEASE)'

clean-tree:
	@test -z "$$(git status --porcelain)" || { echo "commit or remove local changes first:"; git status --short; exit 1; }

docker:
	docker build --target whimsey --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t whimsey:$(VERSION:v%=%) .

# The compose demo: every program in a container, against fake providers.
demo:
	VERSION=$(VERSION) COMMIT=$(COMMIT) DATE=$(DATE) ./examples/demo/demo.sh

demo-down:
	docker compose down -v --remove-orphans
