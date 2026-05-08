# Contributing to Pump.fun Bug Bounty Reports

Thank you for your interest in improving this report. This document outlines the process for contributing new findings, improving existing PoCs, and maintaining this repository.

---

## 📋 Reporting New Vulnerabilities

### Step 1: Check Existing Findings
Before submitting a new finding, check the current issues and report to avoid duplicates:
- Review existing GitHub issues
- Check the [Immunefi bug bounty page](https://immunefi.com/) for scope

### Step 2: Create a New Finding
Use the GitHub issue template:
1. Go to Issues → New Issue → Bug Report
2. Fill in all required fields
3. Attach PoC code
4. Set severity level

### Step 3: PoC Requirements
A valid PoC must include:
- [ ] Clear description of the vulnerability
- [ ] Affected program and instruction names
- [ ] Account layout (signer/writable/PCA flags)
- [ ] Step-by-step exploit flow
- [ ] Working code (tested on devnet)
- [ ] Expected outcome vs actual outcome
- [ ] Screenshots/transaction logs (optional)

---

## 🔧 Improving Existing PoCs

### Code Style
- Use clear, descriptive variable names
- Add comments explaining each step
- Include error handling
- Handle edge cases gracefully

### Documentation
- Update README.md with new findings
- Add setup instructions for new PoCs
- Include expected vs actual behavior
- Document limitations and prerequisites

### Testing
- Test on devnet before submitting
- Include both dry-run and exploit modes
- Handle missing accounts gracefully
- Provide clear error messages

---

## 📁 File Structure

```
Pump.fun-bug-report/
├── README.md                      ← Main documentation
├── REPORT.md                      ← Full bug bounty report
├── SETUP.md                       ← Environment setup guide
├── CONTRIBUTING.md               ← This file
├── Makefile                      ← Convenient commands
├── Anchor.toml                   ← Anchor test configuration
├── package.json                  ← NPM dependencies
│
├── poc/
│   ├── exploit_claim_cashback.js  ← Main PoC script
│   └── package.json               ← POC dependencies
│
├── tests/
│   └── claim_cashback_exploit.ts  ← Anchor test suite
│
├── analysis/
│   ├── idl_analysis.py             ← IDL security scanner
│   └── binary_verification.py     ← Bytecode verifier
│
├── evidence/
│   └── discriminator_proof.txt    ← On-chain evidence
│
└── .github/
    └── ISSUE_TEMPLATE/
        ├── bug_report.yml         ← Bug report template
        └── immunefi-submission.yml ← Immunefi template
```

---

## ⚠️ Responsible Disclosure

- ❌ **NEVER** disclose vulnerabilities publicly
- ❌ **NEVER** test on mainnet
- ❌ **NEVER** include real private keys or seed phrases
- ✅ Submit findings through proper channels (Immunefi)
- ✅ Test only on devnet
- ✅ Remove sensitive data before committing

---

## 🔄 Pull Request Process

1. Fork the repository
2. Create a feature branch: `git checkout -b finding/claim-cashback-fix`
3. Make your changes
4. Test thoroughly on devnet
5. Update documentation
6. Submit a pull request with clear description

---

## 📝 Writing Good PoCs

### Structure
```markdown
## Finding Title

### Severity
CVSS 3.1: X.X (rating)

### Affected Programs
- program: address

### Vulnerability Description
Technical explanation of the bug.

### Root Cause
What is the code-level cause?

### Exploit Flow
1. Step 1
2. Step 2
...

### Account Layout
```
accounts[0]: signer=X, writable=Y, PDA=Z  ← NOTE
...
```

### Recommended Fix
```rust
// BEFORE
// AFTER
```

### PoC
```javascript
// Code here
```
```

### Tips
- Be specific: exact program addresses, discriminators, RPC endpoints
- Use tables for account layouts and comparisons
- Include visual proof (transaction links, screenshots)
- Show both success and failure cases

---

## 🔒 Security

If you discover a security issue, please report it responsibly:

1. **Do NOT** create a public GitHub issue
2. **Do NOT** push to the main branch with sensitive data
3. **DO** submit through Immunefi or private disclosure channels
4. **DO** wait for acknowledgment before disclosing

---

*Last updated: May 8, 2026*
