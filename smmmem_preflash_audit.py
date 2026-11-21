#!/usr/bin/env python3
"""Read-only source audit for SmmMem. Does not modify or build firmware.

Usage from repository root:
    python smmmem_preflash_audit.py
    python smmmem_preflash_audit.py --release-smm Smm_hardened.c

This is an intentionally conservative gate. Passing static checks never means
firmware is safe to flash; firmware-specific validation is still required.
"""
import argparse
import re
from pathlib import Path


def contains(source: str, pattern: str) -> bool:
    return re.search(pattern, source, re.S) is not None


def section(source: str, start: str, end: str) -> str:
    a = source.find(start)
    b = source.find(end, a + len(start)) if a >= 0 else -1
    if a < 0 or b <= a:
        return ""
    return source[a:b]


def report(flag: str, path: str, finding: str) -> None:
    print(f"{flag:5} | {path:20} | {finding}")


def check_smm(path: str, text: str) -> int:
    blocks = 0
    handler = section(text, "static EFI_STATUS HandleRequest(", "static EFI_STATUS ProcessRequest(")
    if not handler:
        report("BLOCK", path, "HandleRequest/ProcessRequest markers not found; cannot audit")
        return 1

    early = handler[:handler.find("  gRuntimeTraceInit = 0;")] if "  gRuntimeTraceInit = 0;" in handler else handler[:1500]
    if contains(early, r"Request->Command\s*==\s*CMD_WRITE_PHYS\s*\|\|\s*Request->Command\s*==\s*CMD_WRITE_VIRT") and "EFI_UNSUPPORTED" in early:
        report("PASS", path, "write-command rejection detected (source-only check)")
    else:
        report("BLOCK", path, "early write-command rejection not confirmed")
        blocks += 1

    comm = section(text, "static EFI_STATUS EFIAPI ConfigCommHandler(", "static EFI_STATUS RegisterConfigComm(")
    if "*CommBufferSize != sizeof(LocalConfig)" in comm and "CopyMemLocal(&LocalConfig" in comm:
        report("PASS", path, "configuration size check and snapshot detected")
    else:
        report("BLOCK", path, "configuration size check/snapshot not confirmed")
        blocks += 1

    if "SmmIsBufferOutsideSmmValid" in text or "SmmIsBufferOutsideSmmValid" in comm:
        report("CHECK", path, "has a buffer-validation reference; audit actual SMRAM exclusion")
    else:
        report("BLOCK", path, "no verified SMRAM exclusion or trusted mailbox-region check")
        blocks += 1

    if "Pml4[Index] =" in text or "CopyPhysWindow(" in text:
        report("BLOCK", path, "page-table remapping/high-memory window remains")
        blocks += 1
    else:
        report("CHECK", path, "no known mapping-window signature; verify physical-access design")

    if "Request = (REQUEST *)(UINTN)gMailboxPhysical" in text:
        report("BLOCK", path, "physical mailbox treated directly as virtual pointer")
        blocks += 1
    else:
        report("CHECK", path, "direct mailbox cast not found; verify mailbox-access method")

    if "CMD_READ_PHYS" in handler and "CopyPhys(Request->Arg1" in handler:
        report("BLOCK", path, "physical-read dispatch lacks a proven permitted-range policy")
        blocks += 1
    else:
        report("CHECK", path, "physical read differs; verify permitted-range policy manually")

    if "if (gSwHandle != 0)" in section(text, "static EFI_STATUS ApplyConfig(", "static EFI_STATUS EFIAPI ConfigCommHandler("):
        report("CHECK", path, "reconfiguration guard is tied to successful SMI registration")

    if "gSystemTable->RuntimeServices->SetVariable" in text:
        report("CHECK", path, "runtime-services fallback is present in SMM code")
    return blocks


def check_dxe(path: str, text: str) -> int:
    blocks = 0
    builder = section(text, "static UINTN BuildSsdt(", "static EFI_STATUS AllocateMailbox(")
    if not builder:
        report("BLOCK", path, "BuildSsdt markers not found; cannot audit")
        return 1
    if contains(builder, r"gMailboxPhysical\s*>\s*0xFFFFFFFFULL") and "gMailboxPhysical == 0" in builder:
        report("PASS", path, "SSDT mailbox address overflow rejection detected")
    else:
        report("BLOCK", path, "SSDT may truncate 64-bit mailbox physical address")
        blocks += 1
    allocator = section(text, "static EFI_STATUS AllocateMailbox(", "static EFI_STATUS InstallWmi(")
    if "AllocateAnyPages" in allocator:
        report("CHECK", path, "mailbox allocation may be above SSDT's 32-bit encoding limit")
    if "static UINT32 gSetupBusy" not in text and "static BOOLEAN gSetupBusy" not in text:
        report("CHECK", path, "setup reentrancy guard not detected; assess callback TPL behavior")
    return blocks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root (default: current directory)")
    parser.add_argument("--release-smm", help="optional SMM source override for inspection only, NOT the build input")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    files = [("src/Smm.c", "smm"), ("src/Dxe.c", "dxe"),
             ("src_dbg01/Smm.c", "smm"), ("src_dbg01/Dxe.c", "dxe")]
    blocks = 0
    print("PRE-FLASH SOURCE AUDIT (READ ONLY)\n")
    if args.release_smm:
        print("IMPORTANT: --release-smm is an inspection override; build.cmd compiles src/Smm.c.\n")
    for filename, kind in files:
        file = Path(args.release_smm) if filename == "src/Smm.c" and args.release_smm else root / filename
        if not file.is_file():
            report("BLOCK", filename, f"source missing: {file}")
            blocks += 1
            continue
        raw = file.read_bytes()
        if b"\x00" in raw:
            report("BLOCK", filename, "binary/NUL content; cannot audit as source")
            blocks += 1
            continue
        source = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        print(f"\n[{filename}] ({file})")
        blocks += check_smm(filename, source) if kind == "smm" else check_dxe(filename, source)
    print("\nMAPPER: independent firmware tree, not covered by these checks.")
    print("BUILD/QA: not compiled, linked, emulated, or tested on hardware by this script.")
    print(f"RESULT: {blocks} unresolved BLOCK finding(s).")
    if blocks:
        print("RECOMMENDATION: DO NOT FLASH based on this incomplete hardening state.")
        return 2
    print("No signature-based BLOCKs detected; this is NOT a firmware-safety approval.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
