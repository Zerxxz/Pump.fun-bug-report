.PHONY: help install dry-run check exploit analyze binary-verify anchor-test clean

# ================================================================
# Pump.fun Bug Bounty — Makefile
# ================================================================
# Convenient aliases for running PoC commands.
#
# USAGE:
#   make install           Install dependencies
#   make dry-run           Run dry run (no TX sent)
#   make check             Check victim UVA balance
#   make exploit           Execute actual exploit on devnet
#   make analyze           Run IDL security analysis
#   make binary-verify     Verify bytecode discriminator
#   make anchor-test       Run Anchor test suite
#   make clean             Remove temp files
#
# ATTACKER_KEYPAIR and VICTIM_PUBKEY must be set in the
# environment or passed as arguments.
#
# Examples:
#   make dry-run ATTACKER_KEYPAIR=~/attacker.json VICTIM_PUBKEY=abc123...
#   make exploit ATTACKER_KEYPAIR=~/attacker.json VICTIM_PUBKEY=abc123...
#   make dry-run  # uses defaults from environment or prompts
# ================================================================

# ── Defaults ──────────────────────────────────────────────────
ATTACKER_KEYPAIR ?= $(shell test -f ~/attacker.json && echo ~/attacker.json || echo "")
VICTIM_PUBKEY    ?= $(shell test -f ~/victim.pubkey && cat ~/victim.pubkey || echo "")
RPC_URL          ?= https://api.devnet.solana.com
export

help:
	@echo "PUMP.FUN BUG BOUNTY — Makefile"
	@echo "================================"
	@echo ""
	@echo "Targets:"
	@echo "  make dry-run       Dry run (structural proof, no TX sent)"
	@echo "  make check         Check victim UVA balance"
	@echo "  make exploit       Execute exploit on devnet (sends TX!)"
	@echo "  make analyze       Run IDL security analysis"
	@echo "  make binary-verify Verify bytecode discriminators"
	@echo "  make anchor-test   Run Anchor test suite"
	@echo "  make install       Install npm dependencies"
	@echo "  make clean         Remove temp files"
	@echo ""
	@echo "Environment:"
	@echo "  ATTACKER_KEYPAIR   Path to attacker keypair JSON (default: ~/attacker.json)"
	@echo "  VICTIM_PUBKEY      Victim's base58 public key"
	@echo "  RPC_URL            RPC URL (default: https://api.devnet.solana.com)"
	@echo ""
	@echo "Examples:"
	@echo "  make dry-run ATTACKER_KEYPAIR=~/attacker.json VICTIM_PUBKEY=abc123..."
	@echo "  make exploit ATTACKER_KEYPAIR=~/attacker.json VICTIM_PUBKEY=abc123..."
	@echo ""

# ── Installation ───────────────────────────────────────────────
install:
	@echo "📦 Installing npm dependencies..."
	cd poc && npm install
	@echo "✅ Done. Run 'make dry-run' to start."

# ── Exploit Commands ──────────────────────────────────────────
dry-run:
	@if [ -z "$(ATTACKER_KEYPAIR)" ] || [ -z "$(VICTIM_PUBKEY)" ]; then \
		echo "❌ Missing required arguments. Set ATTACKER_KEYPAIR and VICTIM_PUBKEY"; \
		echo "   ATTACKER_KEYPAIR=$(ATTACKER_KEYPAIR)"; \
		echo "   VICTIM_PUBKEY=$(VICTIM_PUBKEY)"; \
		echo ""; \
		echo "   Usage: make dry-run ATTACKER_KEYPAIR=path/to/keypair.json VICTIM_PUBKEY=abc123..."; \
		exit 1; \
	fi
	@echo "🚀 Running dry run..."
	@echo "  Attacker: $(ATTACKER_KEYPAIR)"
	@echo "  Victim:   $(VICTIM_PUBKEY)"
	@echo ""
	node poc/exploit_claim_cashback.js "$(ATTACKER_KEYPAIR)" "$(VICTIM_PUBKEY)"

check:
	@if [ -z "$(ATTACKER_KEYPAIR)" ] || [ -z "$(VICTIM_PUBKEY)" ]; then \
		echo "❌ Missing required arguments."; \
		exit 1; \
	fi
	@echo "🔍 Checking victim UVA..."
	node poc/exploit_claim_cashback.js "$(ATTACKER_KEYPAIR)" "$(VICTIM_PUBKEY)" --check-victim

exploit:
	@if [ -z "$(ATTACKER_KEYPAIR)" ] || [ -z "$(VICTIM_PUBKEY)" ]; then \
		echo "❌ Missing required arguments."; \
		exit 1; \
	fi
	@echo "🚨 WARNING: This will send a REAL transaction to devnet!"
	@echo "   Attacker: $(ATTACKER_KEYPAIR)"
	@echo "   Victim:   $(VICTIM_PUBKEY)"
	@echo ""
	@read -p "   Continue? (y/N) " ans; [ "$$ans" = "y" ] || [ "$$ans" = "Y" ] || exit 0; \
	node poc/exploit_claim_cashback.js "$(ATTACKER_KEYPAIR)" "$(VICTIM_PUBKEY)" "$(RPC_URL)" --exploit

# ── Analysis Commands ──────────────────────────────────────────
analyze:
	@echo "🔍 Running IDL security analysis..."
	python3 analysis/idl_analysis.py

analyze-json:
	python3 analysis/idl_analysis.py --json

binary-verify:
	@echo "🔍 Verifying bytecode discriminators on-chain..."
	python3 analysis/binary_verification.py

# ── Anchor Tests ──────────────────────────────────────────────
anchor-test:
	@echo "🧪 Running Anchor test suite..."
	anchor test --provider.cluster=devnet

anchor-test-verbose:
	anchor test --provider.cluster=devnet --verbose

# ── Utility ───────────────────────────────────────────────────
# Derive UVA PDA for a given pubkey
derive-uva:
	@if [ -z "$(VICTIM_PUBKEY)" ]; then \
		echo "❌ VICTIM_PUBKEY not set"; \
		exit 1; \
	fi
	@echo "Deriving UVA PDA for $(VICTIM_PUBKEY)..."
	@echo "UVA = PDA['user_volume_accumulator', $(VICTIM_PUBKEY)]"
	@echo "Program: pump (6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P)"
	@echo "Use the poc/exploit_claim_cashback.js script for full derivation"

# ── Cleanup ───────────────────────────────────────────────────
clean:
	rm -f /tmp/pump_devnet.so /tmp/pump_amm_devnet.so /tmp/pump_fees_devnet.so
	rm -f /tmp/pump-bug-report.log
	cd poc && rm -rf node_modules package-lock.json 2>/dev/null || true
	@echo "✅ Cleaned temp files"
