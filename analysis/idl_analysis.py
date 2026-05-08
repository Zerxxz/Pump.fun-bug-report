#!/usr/bin/env python3
"""
PUMP.FUN BUG BOUNTY — IDL Security Scanner
==========================================
Scans pump.fun IDL files for authorization vulnerabilities.
Specifically looks for writable accounts that are NOT signers.

Usage:
  python3 analysis/idl_analysis.py

This script identified the claim_cashback non-signer vulnerability.
"""

import json
import sys
from pathlib import Path

def analyze_idl(program_name, idl_path):
    """Analyze IDL for authorization issues."""
    with open(idl_path) as f:
        idl = json.load(f)
    
    print(f"\n{'='*60}")
    print(f"ANALYZING: {program_name}")
    print(f"{'='*60}")
    print(f"Program IDL: {idl_path}")
    
    findings = []
    
    for ins in idl.get('instructions', []):
        ins_name = ins['name']
        
        # Check all accounts for non-signer writable pattern
        for acc in ins.get('accounts', []):
            if not isinstance(acc, dict):
                continue
                
            name = acc.get('name', str(acc))
            signer = acc.get('signer', False)
            writable = acc.get('writable', acc.get('mut', False))
            pda = isinstance(acc.get('pda'), dict)
            
            # VULNERABILITY: writable but NOT a signer and NOT a PDA
            # PDAs are safe because they're derived from other inputs
            if writable and not signer and not pda:
                vuln_type = "🚨 NON-SIGNER WRITABLE ACCOUNT"
                print(f"  {ins_name}.{name}: {vuln_type}")
                findings.append({
                    'instruction': ins_name,
                    'account': name,
                    'type': vuln_type,
                    'program': program_name,
                })
    
    return findings

def main():
    base = Path(__file__).parent.parent
    
    print("PUMP.FUN BUG BOUNTY — IDL SECURITY SCANNER")
    print("="*60)
    print("Looking for: writable accounts that are NOT signers")
    print("(These indicate potential authorization bypass)")
    
    idl_dir = base / "pump-public-docs" / "idl"
    if not idl_dir.exists():
        print(f"\n⚠️  IDL directory not found: {idl_dir}")
        print("Downloading from GitHub...")
        import subprocess
        subprocess.run(["git", "clone", "--depth", "1",
            "https://github.com/pump-fun/pump-public-docs",
            str(base / "pump-public-docs")])
        idl_dir = base / "pump-public-docs" / "idl"
    
    all_findings = []
    
    for idl_file in sorted(idl_dir.glob("*.json")):
        prog_name = idl_file.stem  # pump, pump_amm, pump_fees
        findings = analyze_idl(prog_name, idl_file)
        all_findings.extend(findings)
    
    print(f"\n{'='*60}")
    print(f"SUMMARY: {len(all_findings)} potential issues found")
    print("="*60)
    
    # Focus on claim_cashback
    cashback_findings = [f for f in all_findings if 'claim_cashback' in f['instruction']]
    if cashback_findings:
        print("\n🚨 CRITICAL FINDINGS — claim_cashback instructions:")
        for f in cashback_findings:
            print(f"  [{f['program']}] {f['instruction']}.{f['account']}")
        print("\n⚠️  These accounts are writable but NOT signers.")
        print("   If the program uses these to transfer funds, this is a THEFT vulnerability.")
    
    # All non-signer writable
    print("\n📋 All non-signer writable accounts:")
    for f in all_findings:
        print(f"  [{f['program']}] {f['instruction']}.{f['account']}")

if __name__ == "__main__":
    main()
