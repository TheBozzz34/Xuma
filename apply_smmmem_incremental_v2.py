#!/usr/bin/env python3
"""Incremental, fail-closed SmmMem hardening for commit 7ce3204 (v2).

Designed for a checkout where src/Smm.c may already contain the previous
changes. This script does NOT fix unsafe physical-memory access, mailbox trust,
or page-table mapping. It is not a firmware-safety certification.

Run from the repository root:
  python apply_smmmem_incremental_v2.py --check
  python apply_smmmem_incremental.py --apply
  git diff --check

Source matching ignores ASCII whitespace only. It never guesses when source tokens differ.
"""
import argparse
import difflib
import subprocess
from pathlib import Path

EXPECTED_COMMIT = "7ce320424396758029ac24dc761b9048b61af1c1"
CHANGES = {'src/Dxe.c': [('  UINT8 Wdg[20];\n'
                '  if (Capacity < sizeof(gSsdt)) {\n'
                '    return 0;\n'
                '  }\n'
                '  ZeroMem(Buffer, Capacity);\n',
                '  UINT8 Wdg[20];\n'
                "  /* ACPI's DWordConst must not silently truncate a 64-bit mailbox PA. */\n"
                '  if (Capacity < sizeof(gSsdt) || gMailboxPhysical == 0 ||\n'
                '      gMailboxPhysical > 0xFFFFFFFFULL - (MAILBOX_SIZE - 1ULL)) {\n'
                '    return 0;\n'
                '  }\n'
                '  ZeroMem(Buffer, Capacity);\n'),
               ('  Status = gSystemTable->BootServices->AllocatePages(\n'
                '      AllocateAnyPages, EFI_RUNTIME_SERVICES_DATA, Pages, '
                '&gMailboxPhysical);\n',
                '  /* SSDT uses 32-bit physical address constants; keep the mailbox below 4 '
                'GiB. */\n'
                '  gMailboxPhysical = 0xFFFFFFFFULL;\n'
                '  Status = gSystemTable->BootServices->AllocatePages(\n'
                '      AllocateMaxAddress, EFI_RUNTIME_SERVICES_DATA, Pages, '
                '&gMailboxPhysical);\n')],
 'src/Smm.c': [('  if (Request->Magic != REQ_MAGIC) {\n'
                '    return EFI_NOT_FOUND;\n'
                '  }\n'
                '  gRuntimeTraceInit = 0;\n',
                '  if (Request->Magic != REQ_MAGIC) {\n'
                '    return EFI_NOT_FOUND;\n'
                '  }\n'
                '  /* Fail closed until an authenticated, range-restricted write policy '
                'exists. */\n'
                '  if (Request->Command == CMD_WRITE_PHYS ||\n'
                '      Request->Command == CMD_WRITE_VIRT) {\n'
                '    Reply(Response, Request, EFI_UNSUPPORTED, 0, 0, 0);\n'
                '    return EFI_UNSUPPORTED;\n'
                '  }\n'
                '  gRuntimeTraceInit = 0;\n'),
               ('static EFI_STATUS ApplyConfig(CONFIG *Config, const char *Source) {\n'
                '  EFI_STATUS Status;\n'
                '\n'
                '  if (Config == 0 ||\n'
                '      Config->Magic != CONFIG_MAGIC ||\n'
                '      Config->MailboxPhysical == 0 ||\n'
                '      Config->MailboxSize < MAILBOX_SIZE) {\n',
                'static EFI_STATUS ApplyConfig(CONFIG *Config, const char *Source) {\n'
                '  EFI_STATUS Status;\n'
                '\n'
                '  if (Config == 0 ||\n'
                '      Config->Magic != CONFIG_MAGIC ||\n'
                '      Config->MailboxPhysical == 0 ||\n'
                '      (Config->MailboxPhysical & (PAGE_SIZE - 1ULL)) != 0 ||\n'
                '      Config->MailboxPhysical > 0xFFFFFFFFULL - (MAILBOX_SIZE - 1ULL) ||\n'
                '      Config->MailboxSize != MAILBOX_SIZE ||\n'
                '      Config->SwSmiValue != SW_SMI_VALUE) {\n'),
               ('    DebugSmm(DBG_SMM_CONFIG_APPLIED, EFI_INVALID_PARAMETER);\n'
                '    return EFI_INVALID_PARAMETER;\n'
                '  }\n'
                '  gMailboxPhysical = Config->MailboxPhysical;\n',
                '    DebugSmm(DBG_SMM_CONFIG_APPLIED, EFI_INVALID_PARAMETER);\n'
                '    return EFI_INVALID_PARAMETER;\n'
                '  }\n'
                '  /* Repeated delivery is allowed only when configuration is identical. */\n'
                '  if (gSwHandle != 0) {\n'
                '    return Config->MailboxPhysical == gMailboxPhysical &&\n'
                '                   Config->MailboxSize == gMailboxSize &&\n'
                '                   Config->SwSmiValue == gSwSmiValue\n'
                '               ? EFI_SUCCESS : EFI_UNSUPPORTED;\n'
                '  }\n'
                '  gMailboxPhysical = Config->MailboxPhysical;\n'),
               ('static EFI_STATUS EFIAPI ConfigCommHandler(EFI_HANDLE DispatchHandle,\n'
                '                                           const VOID *Context,\n'
                '                                           VOID *CommBuffer,\n'
                '                                           UINTN *CommBufferSize) {\n'
                '  (void)DispatchHandle;\n'
                '  (void)Context;\n'
                '  (void)CommBufferSize;\n'
                '  Log("smm config comm received\\n");\n'
                '  return ApplyConfig((CONFIG *)CommBuffer, "comm");\n'
                '}\n',
                'static EFI_STATUS EFIAPI ConfigCommHandler(EFI_HANDLE DispatchHandle,\n'
                '                                           const VOID *Context,\n'
                '                                           VOID *CommBuffer,\n'
                '                                           UINTN *CommBufferSize) {\n'
                '  CONFIG LocalConfig;\n'
                '  (void)DispatchHandle;\n'
                '  (void)Context;\n'
                '  if (CommBuffer == 0 || CommBufferSize == 0 ||\n'
                '      *CommBufferSize != sizeof(LocalConfig)) {\n'
                '    return EFI_INVALID_PARAMETER;\n'
                '  }\n'
                '  /* Snapshot the untrusted message to avoid repeated external reads. */\n'
                '  CopyMemLocal(&LocalConfig, CommBuffer, sizeof(LocalConfig));\n'
                '  Log("smm config comm received\\n");\n'
                '  return ApplyConfig(&LocalConfig, "comm");\n'
                '}\n')],
 'src_dbg01/Dxe.c': [('  UINT8 Wdg[20];\n'
                      '  if (Capacity < sizeof(gSsdt)) {\n'
                      '    return 0;\n'
                      '  }\n'
                      '  ZeroMem(Buffer, Capacity);\n',
                      '  UINT8 Wdg[20];\n'
                      "  /* ACPI's DWordConst must not silently truncate a 64-bit mailbox PA. "
                      '*/\n'
                      '  if (Capacity < sizeof(gSsdt) || gMailboxPhysical == 0 ||\n'
                      '      gMailboxPhysical > 0xFFFFFFFFULL - (MAILBOX_SIZE - 1ULL)) {\n'
                      '    return 0;\n'
                      '  }\n'
                      '  ZeroMem(Buffer, Capacity);\n'),
                     ('  Status = gSystemTable->BootServices->AllocatePages(\n'
                      '      AllocateAnyPages, EFI_RUNTIME_SERVICES_DATA, Pages, '
                      '&gMailboxPhysical);\n',
                      '  /* SSDT uses 32-bit physical address constants; keep the mailbox '
                      'below 4 GiB. */\n'
                      '  gMailboxPhysical = 0xFFFFFFFFULL;\n'
                      '  Status = gSystemTable->BootServices->AllocatePages(\n'
                      '      AllocateMaxAddress, EFI_RUNTIME_SERVICES_DATA, Pages, '
                      '&gMailboxPhysical);\n')],
 'src_dbg01/Smm.c': [('  if (Request->Magic != REQ_MAGIC) {\n'
                      '    gSmmDebugState.RuntimeInvalidMagicCount++;\n'
                      '    return EFI_NOT_FOUND;\n'
                      '  }\n'
                      '  if (Request->DataSize > REQUEST_SIZE - 48U) {\n',
                      '  if (Request->Magic != REQ_MAGIC) {\n'
                      '    gSmmDebugState.RuntimeInvalidMagicCount++;\n'
                      '    return EFI_NOT_FOUND;\n'
                      '  }\n'
                      '  /* Fail closed until an authenticated, range-restricted write policy '
                      'exists. */\n'
                      '  if (Request->Command == CMD_WRITE_PHYS ||\n'
                      '      Request->Command == CMD_WRITE_VIRT) {\n'
                      '    Reply(Response, Request, EFI_UNSUPPORTED, 0, 0, 0);\n'
                      '    return EFI_UNSUPPORTED;\n'
                      '  }\n'
                      '  if (Request->DataSize > REQUEST_SIZE - 48U) {\n'),
                     ('static EFI_STATUS ApplyConfig(CONFIG *Config, const char *Source) {\n'
                      '  EFI_STATUS Status;\n'
                      '\n'
                      '  if (Config == 0 ||\n'
                      '      Config->Magic != CONFIG_MAGIC ||\n'
                      '      Config->MailboxPhysical == 0 ||\n'
                      '      Config->MailboxSize < MAILBOX_SIZE) {\n',
                      'static EFI_STATUS ApplyConfig(CONFIG *Config, const char *Source) {\n'
                      '  EFI_STATUS Status;\n'
                      '\n'
                      '  if (Config == 0 ||\n'
                      '      Config->Magic != CONFIG_MAGIC ||\n'
                      '      Config->MailboxPhysical == 0 ||\n'
                      '      (Config->MailboxPhysical & (PAGE_SIZE - 1ULL)) != 0 ||\n'
                      '      Config->MailboxPhysical > 0xFFFFFFFFULL - (MAILBOX_SIZE - 1ULL) '
                      '||\n'
                      '      Config->MailboxSize != MAILBOX_SIZE ||\n'
                      '      Config->SwSmiValue != SW_SMI_VALUE) {\n'),
                     ('    DebugSmm(DBG_SMM_CONFIG_APPLIED, EFI_INVALID_PARAMETER);\n'
                      '    return EFI_INVALID_PARAMETER;\n'
                      '  }\n'
                      '  gMailboxPhysical = Config->MailboxPhysical;\n',
                      '    DebugSmm(DBG_SMM_CONFIG_APPLIED, EFI_INVALID_PARAMETER);\n'
                      '    return EFI_INVALID_PARAMETER;\n'
                      '  }\n'
                      '  /* Repeated delivery is allowed only when configuration is '
                      'identical. */\n'
                      '  if (gSwHandle != 0) {\n'
                      '    return Config->MailboxPhysical == gMailboxPhysical &&\n'
                      '                   Config->MailboxSize == gMailboxSize &&\n'
                      '                   Config->SwSmiValue == gSwSmiValue\n'
                      '               ? EFI_SUCCESS : EFI_UNSUPPORTED;\n'
                      '  }\n'
                      '  gMailboxPhysical = Config->MailboxPhysical;\n'),
                     ('static EFI_STATUS EFIAPI ConfigCommHandler(EFI_HANDLE DispatchHandle,\n'
                      '                                            const VOID *Context,\n'
                      '                                            VOID *CommBuffer,\n'
                      '                                            UINTN *CommBufferSize) {\n'
                      '  (void)DispatchHandle;\n'
                      '  (void)Context;\n'
                      '  (void)CommBufferSize;\n'
                      '  Log("smm config comm received\\n");\n'
                      '  return ApplyConfig((CONFIG *)CommBuffer, "comm");\n'
                      '}\n',
                      'static EFI_STATUS EFIAPI ConfigCommHandler(EFI_HANDLE DispatchHandle,\n'
                      '                                            const VOID *Context,\n'
                      '                                            VOID *CommBuffer,\n'
                      '                                            UINTN *CommBufferSize) {\n'
                      '  CONFIG LocalConfig;\n'
                      '  (void)DispatchHandle;\n'
                      '  (void)Context;\n'
                      '  if (CommBuffer == 0 || CommBufferSize == 0 ||\n'
                      '      *CommBufferSize != sizeof(LocalConfig)) {\n'
                      '    return EFI_INVALID_PARAMETER;\n'
                      '  }\n'
                      '  CopyMemLocal(&LocalConfig, CommBuffer, sizeof(LocalConfig));\n'
                      '  Log("smm config comm received\\n");\n'
                      '  return ApplyConfig(&LocalConfig, "comm");\n'
                      '}\n')]}


def compact_with_positions(blob):
    """Return non-whitespace bytes and a map back to original byte offsets.

    Whitespace-only tolerance is intentional. Source tokens, comments, and
    constants must still match exactly. No fuzzy token substitutions.
    """
    positions = [i for i, byte in enumerate(blob) if byte not in b" \t\r\n\f\v"]
    return bytes(blob[i] for i in positions), positions


def locate_whitespace_insensitive(blob, fragment):
    normalized, positions = compact_with_positions(blob)
    needle, _ = compact_with_positions(fragment)
    if not needle:
        raise ValueError("empty source fragment")
    count = normalized.count(needle)
    if count != 1:
        return count, None

    first_token = positions[normalized.find(needle)]
    last_token = positions[normalized.find(needle) + len(needle) - 1]
    # Only replace complete lines, never a fragment embedded in an expression.
    line_start = blob.rfind(b"\n", 0, first_token) + 1
    line_end = blob.find(b"\n", last_token)
    line_end = len(blob) if line_end == -1 else line_end + 1
    if blob[line_start:first_token].strip() or blob[last_token + 1:line_end].strip():
        raise ValueError("fragment does not align to full source lines")
    return 1, (line_start, line_end)


def stage(path, modifications):
    raw = path.read_bytes()
    if b"\r" in raw.replace(b"\r\n", b""):
        raise ValueError(f"{path}: inconsistent line endings")
    is_crlf = b"\r\n" in raw
    data = raw.replace(b"\r\n", b"\n")
    counts = {"already_present": 0, "new": 0}

    for index, (before, after) in enumerate(modifications, 1):
        old_count, old_span = locate_whitespace_insensitive(data, before.encode('utf-8'))
        new_count, _ = locate_whitespace_insensitive(data, after.encode('utf-8'))
        if old_count == 1 and new_count == 0:
            start, end = old_span
            data = data[:start] + after.encode('utf-8') + data[end:]
            counts['new'] += 1
        elif old_count == 0 and new_count == 1:
            counts['already_present'] += 1
        else:
            raise ValueError(
                f"{path}: change {index} not uniquely identified "
                f"(old={old_count}, new={new_count}); nothing written. "
                "Source tokens differ from expected; inspect the actual file."
            )
    result = data.replace(b"\n", b"\r\n") if is_crlf else data
    return raw, result, counts


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    p = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True)
    if p.returncode or p.stdout.strip() != EXPECTED_COMMIT:
        raise ValueError("Source commit mismatch; expected 7ce3204. No modifications made.")
    staged = {}
    for fn, replacements in CHANGES.items():
        path = Path(fn)
        if not path.is_file():
            raise ValueError(f"Missing {path}; nothing written")
        staged[path] = stage(path, replacements)
        print(f"{fn}: {staged[path][2]['new']} pending, "
              f"{staged[path][2]['already_present']} already applied")
    if args.check:
        for path, (old, new, _) in staged.items():
            if old == new:
                continue
            # Preview meaningful changes, not CRLF/LF formatting differences.
            prev = old.decode("utf-8").replace("\r\n", "\n").splitlines(keepends=True)
            next_ = new.decode("utf-8").replace("\r\n", "\n").splitlines(keepends=True)
            print("".join(difflib.unified_diff(prev, next_,
                                               fromfile=str(path),
                                               tofile=str(path) + " (proposed)",
                                               n=2)))
        print("CHECK OK: all fragments identified; nothing written. This is not a flash approval.")
        return
    written = []
    try:
        for path, (raw, new, _) in staged.items():
            if raw != new:
                path.write_bytes(new)
                written.append(path)
    except Exception:
        for path in written:
            path.write_bytes(staged[path][0])
        raise
    print("APPLIED. Run git diff --check, git diff, then the preflash audit.")
    print("WARNING: physical access and mailbox isolation blockers are unresolved; DO NOT FLASH.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit("ERROR: " + str(exc))
