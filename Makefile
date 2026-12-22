.DEFAULT_GOAL := help

.PHONY: help
help:
	@printf "%s\n" "Tunnelbun commands" "  ./deploy/quickstart.sh  Bootstrap a clean Debian/Ubuntu host" "  make install            Install persistent mDNS/HTTPS controller" "  make dev                Run a checkout-local development controller" "  make upgrade            Rebuild and upgrade existing standard services" "  make doctor             Compact health (VERBOSE=1 for details)" "  make status             Service and version overview" "  make reset-password     Recover administrator credentials" "  make cluster-report     Verify versions and refresh Kubernetes inventory" "  make dns-repair         Restore configured DNS" "  make trust-ca           Opt in to local system CA trust" "  make turn-setup         Configure private RTC relay" "  make backup            Encrypted offline controller snapshot" "  make backup-online     Online encrypted controller snapshot" "  make restore-check     Verify and stage an encrypted snapshot" "  make restore-postgres  Restore to a separate empty PostgreSQL database" "  make test / make vet    Validation" "  make uninstall          DESTRUCTIVE full development reset"

.PHONY: deps build controller agent test test-offline vet clean run
BUILD_ID = $(shell python3 deploy/build-id.py)
BUILD_FLAGS = -buildvcs=false -trimpath -ldflags "-X tunnelbun/internal/buildinfo.Revision=$(BUILD_ID)"

deps:
	go mod tidy
	go mod verify

build: controller agent bundles

controller:
	@test -f go.sum || $(MAKE) deps
	mkdir -p bin
	CGO_ENABLED=1 go build $(BUILD_FLAGS) -o bin/tunnelbun ./cmd/tunnelbun

agent:
	mkdir -p bin
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -o bin/tunnelbunctl ./cmd/tunnelbunctl

test:
	@test -f go.sum || $(MAKE) deps
	go test -race ./...

test-offline:
	GOPROXY=off go test -race ./internal/... ./cmd/tunnelbunctl ./pkg/...
	GOPROXY=off go test -race cmd/tunnelbun/main.go cmd/tunnelbun/startup.go cmd/tunnelbun/relational_storage.go cmd/tunnelbun/identity_key.go cmd/tunnelbun/relational_storage_test.go cmd/tunnelbun/identity_key_test.go

vet:
	@test -f go.sum || $(MAKE) deps
	go vet ./...

run: controller
	./bin/tunnelbun

clean:
	rm -rf bin

.PHONY: bundles
bundles:
	mkdir -p bin
	@set -eu; for arch in amd64 arm64; do \
	  dir=$$(mktemp -d); \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(BUILD_FLAGS) -o $$dir/tunnelbunctl ./cmd/tunnelbunctl; \
	  cp deploy/tunnelbunctl.service deploy/tunnelbun-dns.service deploy/tunnelbun-dns-refresh deploy/tunnelbun-dns-refresh.service deploy/tunnelbun-dns-refresh.timer deploy/tunnelbun-mdns-overlay.service $$dir/; \
	  tar -C $$dir -czf $$dir/agent.tar.gz tunnelbunctl tunnelbunctl.service tunnelbun-dns.service tunnelbun-dns-refresh tunnelbun-dns-refresh.service tunnelbun-dns-refresh.timer tunnelbun-mdns-overlay.service; \
	  mv $$dir/agent.tar.gz bin/tunnelbunctl-linux-$$arch.tar.gz; \
	  rm -rf $$dir; \
	done

# Destructive development reset (system-wide standard installation + this checkout).
# Run from a trusted checkout. CONFIRM=1 is intended for unattended test hosts.
.PHONY: uninstall
uninstall:
	sudo python3 -I deploy/uninstall.py $(if $(filter 1,$(CONFIRM)),--yes,)

.PHONY: uninstall-audit
uninstall-audit:
	sudo python3 -I deploy/uninstall.py --audit

.PHONY: test-uninstall
test-uninstall:
	python3 -B -m unittest discover -s tests -p test_uninstall.py

.PHONY: dev reset-password status
# Local mDNS development. LAN_HOST=tunnelbun.local make dev for an Avahi hostname override.
dev: build
	./deploy/dev.sh

reset-password: controller
	@if [ "$$(systemctl show tunnelbun.service -p LoadState --value 2>/dev/null)" = loaded ]; then ./deploy/host.sh reset-password; else ./deploy/dev.sh reset; fi

.PHONY: install upgrade doctor check-agent reset-installed-password
install:
	./deploy/host.sh install

upgrade: build
	./deploy/host.sh upgrade
	python3 -I deploy/cluster-apps.py refresh-services

doctor:
	@./deploy/host.sh doctor $(if $(filter 1,$(VERBOSE)),--verbose,)

.PHONY: dns-repair trust-ca
dns-repair:
	./deploy/host.sh dns-repair

trust-ca:
	./deploy/host.sh trust-ca

check-agent: agent
	./deploy/host.sh check-agent

reset-installed-password:
	./deploy/host.sh reset-password

status:
	@./deploy/host.sh versions
	@echo 'Local controller and agent service state:'
	@systemctl --no-pager status tunnelbun tunnelbunctl tunnelbun-dns tunnelbun-dns-refresh.timer tunnelbun-turn || true
	@echo 'Agent diagnostic (requires root): sudo tunnelbunctl doctor'

.PHONY: turn-setup turn-check turn-status turn-stop
# Use the same STATE_FILE/TURN_CONFIG_FILE as your controller.
turn-setup:
	python3 deploy/turn-setup.py --ip "$(or $(TURN_IP),auto)" --interface "$(or $(TURN_INTERFACE),bun0)" $(if $(TURN_CONFIG_FILE),--config "$(TURN_CONFIG_FILE)",$(if $(STATE_FILE),--config "$(dir $(STATE_FILE))turn.json",$(shell if [ "$$(systemctl show tunnelbun.service -p LoadState --value 2>/dev/null)" = loaded ]; then echo --installed; fi)))

turn-check: controller
	@if [ "$$(systemctl show tunnelbun.service -p LoadState --value 2>/dev/null)" = loaded ] && [ -z "$$TURN_CONFIG_FILE$$STATE_FILE" ]; then sudo -u tunnelbun env STATE_FILE=/var/lib/tunnelbun/state.sqlite3 /usr/local/bin/tunnelbun turn-check; else ./bin/tunnelbun turn-check; fi

turn-status:
	systemctl status tunnelbun-turn --no-pager

turn-stop:
	sudo systemctl disable --now tunnelbun-turn.service
	@echo 'Remove the private turn.json and restart the controller to disable advertised ICE servers.'

.PHONY: cluster-report cluster-status
cluster-report: check-agent
	sudo /usr/local/bin/tunnelbunctl cluster-report

cluster-status:
	@echo 'Local cluster host diagnostics (no cluster changes):'
	@docker version --format 'Docker server: {{.Server.Version}}' || true
	@k3d version || true
	@kubectl version --client || true
	@k3d cluster list || true
	@systemctl --no-pager status tunnelbun-cluster-report.timer || true
	@echo 'To refresh dashboard: make cluster-report'

.PHONY: test-install
test-install: controller agent
	python3 -B -m unittest discover -s tests -p test_host_workflow.py

.PHONY: test-agent-vpn
test-agent-vpn:
	@set -e; for test in test_agent_vpn.py test_managed_agent.py test_gpu_workload.py test_filesystem_confinement.py test_confinement_hardening.py test_execution_host.py; do \
	  python3 -B -m unittest discover -s tests -p "$$test"; \
	done

# Production release gate: a missing scanner is a failed gate, not a clean scan.
.PHONY: test-all security-check release-check
test-all: build
	go test -race ./...
	go vet ./...
	python3 -B -m unittest discover -s tests -p 'test_*.py'
	python3 tests/storage_smoke.py --new bin/tunnelbun
	@if command -v node >/dev/null; then node --check internal/control/web/rtc-client.js && node --check internal/control/web/rtc-push.js && node --check internal/control/web/rtc-push-sw.js && node tests/rtc_permission.cjs && node tests/rtc_push.cjs && node tests/rtc_directory.cjs; else echo 'Install Node.js for RTC syntax validation'; exit 1; fi

# Pin the scanner independently of the application's dependency graph.
GOVULNCHECK_VERSION ?= v1.11.0
.PHONY: security-tools
security-tools:
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

security-check:
	./deploy/release-scan.sh

release-check: test-all
	./deploy/release-scan.sh --binaries
	@echo 'Automated gates passed. Independent review and live deployment gates are still required before promotion.'

.PHONY: backup restore-check
# Standard installed controller only. Stop it before taking the offline snapshot.
backup:
	@test -n "$(BACKUP)" || { echo 'Usage: make backup BACKUP=/absolute/path/tunnelbun.gpg'; exit 1; }
	sudo /usr/bin/python3 -I deploy/backup.py backup "$(BACKUP)"

restore-check:
	@test -n "$(BACKUP)" && test -n "$(NAME)" || { echo 'Usage: make restore-check BACKUP=/absolute/path/tunnelbun.gpg NAME=test-restore'; exit 1; }
	sudo /usr/bin/python3 -I deploy/backup.py restore-check "$(BACKUP)" --name "$(NAME)"


.PHONY: backup-online restore-postgres
# Online SQLite or PostgreSQL; never run concurrently with install, upgrade or CA rotation.
backup-online:
	@test -n "$(BACKUP)" || { echo 'Usage: make backup-online BACKUP=/absolute/path/tunnelbun.gpg'; exit 1; }
	sudo /usr/bin/python3 -I deploy/backup.py backup "$(BACKUP)" --online

# A separately provisioned EMPTY database is required. This does not switch the service.
restore-postgres:
	@test -n "$(BACKUP)" && test -n "$(NAME)" && test -n "$(RECOVERY_DSN_FILE)" || { echo 'Usage: make restore-postgres BACKUP=/absolute/path/tunnelbun.gpg NAME=drill RECOVERY_DSN_FILE=/absolute/path/private-dsn'; exit 1; }
	sudo /usr/bin/python3 -I deploy/backup.py restore-postgres "$(BACKUP)" --name "$(NAME)" --dsn-file "$(RECOVERY_DSN_FILE)"

# Check generated DNS policy against the installed resolver, without starting it.
.PHONY: test-dns
test-dns:
	@command -v dnsmasq >/dev/null || { echo 'Install dnsmasq-base before running the DNS syntax regression.' >&2; exit 1; }
	go test -count=1 -v ./internal/dnsfilter
	python3 -B -m unittest discover -s tests -p test_dns_refresh.py

.PHONY: provision-local provision-local-gpu
# Non-secret registration coordinates only. The token is read by the helper, never by Make.
provision-local provision-local-gpu: export TUNNELBUN_SETUP_CONNECTOR := $(CONNECTOR)
provision-local provision-local-gpu: export TUNNELBUN_SETUP_CONTROLLER := $(CONTROLLER)
provision-local provision-local-gpu: export TUNNELBUN_SETUP_MODE := $(MODE)
provision-local provision-local-gpu: export TUNNELBUN_SETUP_REGISTER := $(REGISTER)
provision-local:
	python3 deploy/provision-local.py

provision-local-gpu:
	python3 deploy/provision-local.py --prepare-gpu

.PHONY: scale-check
# Override COUNTS=100,1000,5000 CONCURRENCY=32 TRANSPORT=handler
scale-check:
	./deploy/scale-check.sh "$(COUNTS)" "$(CONCURRENCY)" "$(TRANSPORT)"

.PHONY: reset-kubernetes
reset-kubernetes:
	sudo python3 -I deploy/uninstall.py --clusters-only $(if $(filter 1,$(CONFIRM)),--yes,) $(if $(PROFILE),--profile '$(PROFILE)',)

# User-facing real-process acceptance; fixture state is isolated and reports are private.
.PHONY: test-user
test-user:
	python3 tests/user_e2e/run.py --pipkin "$(or $(PIPKIN_DIR),../pipkin)" --profile "$(or $(PROFILE),standard)" $(E2E_ARGS)

.PHONY: test-tunnelbun-user
test-tunnelbun-user:
	python3 tests/user_e2e/run.py --product tunnelbun --profile "$(or $(PROFILE),standard)" $(E2E_ARGS)
