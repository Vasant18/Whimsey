GO       ?= go
FUZZTIME ?= 10s

# Release builds. The same commit and SOURCE_DATE_EPOCH give the same bytes.
VERSION           ?= v0.1.0
COMMIT            ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell test -z "$$(git status --porcelain 2>/dev/null)" || echo -dirty)
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 1)
DATE               = $(shell date -u -r $(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS            = -s -w -buildid= -X main.version=$(VERSION:v%=%) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: check fmt vet test contract e2e attack fuzz build docker demo demo-down

check: fmt vet test

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 ./...

# contracttest is a module of its own, with a real AgentShield control plane. A
# workspace made for the run joins it to this tree. The cd takes the same path as
# CURDIR, which differs from the shell's own behind a link such as /tmp.
contract:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
		GOWORK="$$dir/go.work" $(GO) work init "$(CURDIR)" "$(CURDIR)/contracttest"; \
		cd "$(CURDIR)/contracttest"; GOWORK="$$dir/go.work" $(GO) vet ./...; \
		GOWORK="$$dir/go.work" $(GO) test -race -count=1 ./...

# The built programs against a real control plane and the fake GitHub, over TLS,
# on the ports in RUNNING.md.
e2e:
	./scripts/e2e.sh

# A hostile agent, provider and disk against the built broker, on the ports in
# RUNNING.md. ATTACK passes flags, such as ATTACK="--scenario browser".
attack:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
		$(GO) build -o "$$dir/" ./cmd/whimsey ./cmd/whimsey-attack github.com/Vasant18/krypt/cmd/krypt; \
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
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o bin/whimsey ./cmd/whimsey

docker:
	docker build --target whimsey --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t whimsey:$(VERSION:v%=%) .

# The compose demo: every program in a container, against fake providers.
demo:
	VERSION=$(VERSION) COMMIT=$(COMMIT) DATE=$(DATE) ./examples/demo/demo.sh

demo-down:
	docker compose down -v --remove-orphans
