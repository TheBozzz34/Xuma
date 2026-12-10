# Xuma

Xuma is a fork of SmmMem. It gives a Windows application access to memory through
UEFI System Management Mode (SMM). A Windows kernel driver is not necessary.
Xuma also has an SMM payload mapper.

The Windows client sends a request to an ACPI WMI method. The method copies the
request to a shared mailbox. It then triggers a software System Management
Interrupt (SMI). The SMM handler processes the request. The handler returns the
response through the mailbox.

## Directories

- `src/`: Memory access firmware, Windows client, and debug reader.
- `src_dbg01/`: Debug firmware, Windows client, and debug reader.
- `mapper/`: Payload host, DXE bridge, sample payload, and Windows client.
- `tools/`: Offline checks and Windows diagnostic tools.
- `docs/`: Test matrix, transport notes, timing notes, and roadmap.

The memory firmware in `src/` and `src_dbg01/` uses different response sizes.
Use the client and the debug reader from the same directory as the firmware.

## Requirements

The build requires these items:

- Windows.
- An x64 Visual Studio Developer Command Prompt.
- EDK2 BaseTools (`GenSec.exe` and `GenFfs.exe`) for the `src/` build.

A system that uses the firmware modules must support UEFI. The board, firmware,
and Windows version can affect compatibility.

**CAUTION:** A change to the firmware can prevent the system from starting.
Make sure that you can recover the system. Keep a verified copy of the original
firmware. Follow the recovery procedure for the board. Firmware verification or
security settings can prevent modified firmware from operating.

## Build

Open an x64 Visual Studio Developer Command Prompt. Go to the repository root.
Run the applicable command:

```bat
src\build.cmd
src_dbg01\build.cmd
mapper\build.cmd
```

Each command builds one set of files:

| Command | Output directory | Files |
|---|---|---|
| `src\build.cmd` | `src\Work\build_debug04` | `Dxe.efi`, `Smm.efi`, `Dxe.ffs`, `Smm.ffs`, `Client.exe`, `DbgRead.exe` |
| `src_dbg01\build.cmd` | `src_dbg01\Work\build` | `Dxe.efi`, `Smm.efi`, `Client.exe`, `DbgRead.exe` |
| `mapper\build.cmd` | `mapper\Work\build` | `DxeBridge.efi`, `SmmHost.efi`, `Payload.efi`, `SmmClient.exe` |

The `src` build makes FFS files from its EFI files. The build script looks for
BaseTools in `%TOOLS%`. If `TOOLS` is not set, it uses
`D:\edk2\BaseTools\Bin\Win32`. The other build scripts do not make FFS files.

The procedure to install the modules depends on the firmware image and the
board. The build scripts do not change or flash a firmware image.

## Memory API

The file `src/Api.h` contains the API declarations. The API can do these tasks:

- Find processes, modules, and exports.
- Translate virtual addresses.
- Read and write physical memory.
- Read and write virtual memory.
- Dump a module.

The API functions return zero if an operation fails. The `Dump` function fills
unreadable chunks with zeros. The output does not show which zeros come from
unreadable memory.

To use the API in an application, compile `Client.c` with `API_ONLY` defined.
For example, save this code as `app.c` in the repository root:

```c
#include <stdio.h>
#include "src/Api.h"

int main(void) {
    if (!Init()) {
        fprintf(stderr, "Could not open the WMI block\n");
        return 1;
    }

    if (!Ping()) {
        fprintf(stderr, "Ping failed\n");
        Close();
        return 1;
    }

    puts("Ping succeeded");
    Close();
    return 0;
}
```

Compile the application:

```bat
cl /nologo /W4 /O2 /DUNICODE /D_UNICODE /DAPI_ONLY app.c src\Client.c
```

Start Windows with the applicable firmware. Run `Client.exe ping` to check the
WMI path. The `src` client also has a `readtest` command. This test reads a
known pattern from the client's locked memory. It compares the data with the
known pattern. It does not send memory-write requests.

## Debugging

Start an elevated Windows session. Run `DbgRead.exe` from the same directory as
the firmware build. The program reads firmware debug variables. It scans ACPI
tables for project markers. It also sends a WMI ping.

The `src` debug reader shows the SMM initialization trace for the current boot,
if the trace is available. Older nonvolatile state can contain data from an
earlier boot.

If ping fails, check for the ACPI marker. Examine the DXE and SMM stages and
status codes. Record the board model, firmware version, and Windows version.
Keep the logs. Refer to the [test matrix](docs/TEST_MATRIX.md) for more checks.

To run the offline checks, use these commands:

```bat
py tools\check_protocol_consistency.py
py tools\validate_request_vectors.py
```

The offline checks do not require installed firmware.

## Mapper

The mapper is separate from the memory API. `DxeBridge.efi` sets up the WMI
connection. `SmmHost.efi` loads a PE32+ payload into System Management RAM
(SMRAM). The bridge can load `\EFI\SMM\PAYLOAD.EFI` during boot. The Windows
client can also load a payload after boot:

```bat
SmmClient.exe ping
SmmClient.exe status
SmmClient.exe doorbell
SmmClient.exe unload
SmmClient.exe reload C:\path\to\Payload.efi
```

A payload must be self-contained. The mapper does not support imports. The
payload hash checks data integrity. It does not authenticate the payload. A
user with access to the mapper WMI method can stage a payload. The mapper and
the memory API use different WMI GUIDs and SMI values.

## Additional information

Memory access and payload loading use firmware privileges. Limit access to the
WMI methods. Use Xuma only on systems that you have authorization to test.

Windows structure discovery and firmware behavior can differ between systems.
A successful build does not show that the firmware is compatible with a board.

For more information, refer to these documents:

- [WMI transport](docs/WMI_TRANSPORT.md)
- [SMM timing](docs/SMM_TIMING.md)
- [Test matrix](docs/TEST_MATRIX.md)
- [Roadmap](docs/ROADMAP.md)

## License

[MIT](LICENSE)
