/**
 * MIT License
 * 
 * Copyright (c) 2026 Rayan Ziani
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "Api.h"

#define WMIGUID_EXECUTE 0x0010
#define WMI_METHOD_ID 1U
#define REQUEST_SIZE 4096U
#define RESPONSE_SIZE    4096U   // was 512U
#define RESPONSE_DATA_SIZE 4040U // was 352U
#define REQ_MAGIC 0x5145524D4D5355ULL
#define RESP_MAGIC 0x5345524D4D5355ULL
#define STATUS_OK 0U

#define CMD_PING 1U
#define CMD_READ_PHYS 2U
#define CMD_WRITE_PHYS 3U
#define CMD_TRANSLATE_VIRT 4U
#define CMD_READ_VIRT 5U
#define CMD_WRITE_VIRT 6U
#define CMD_FIND_PROCESS_PID 7U
#define CMD_FIND_PROCESS_NAME 8U
#define CMD_FIND_MODULE 9U
#define CMD_FIND_KERNEL_MODULE 10U
#define CMD_FIND_EXPORT 11U

typedef ULONG(WINAPI *WMI_OPEN_BLOCK)(GUID *Guid, DWORD DesiredAccess,
                                      HANDLE *DataBlockHandle);
typedef ULONG(WINAPI *WMI_EXECUTE_METHOD_W)(HANDLE DataBlockHandle,
                                            const wchar_t *InstanceName,
                                            ULONG MethodId,
                                            ULONG InBufferSize,
                                            void *InBuffer,
                                            ULONG *OutBufferSize,
                                            void *OutBuffer);
typedef ULONG(WINAPI *WMI_CLOSE_BLOCK)(HANDLE DataBlockHandle);

#pragma pack(push, 1)
typedef struct {
  uint64_t Magic;
  uint32_t Command;
  uint32_t DataSize;
  uint64_t Sequence;
  uint64_t Arg1;
  uint64_t Arg2;
  uint64_t Arg3;
  uint8_t Data[1];
} REQUEST;

typedef struct {
  uint64_t Magic;
  uint32_t Status;
  uint32_t Command;
  uint32_t DataSize;
  uint64_t Sequence;
  uint64_t Result;
  uint8_t Data[RESPONSE_DATA_SIZE];
} RESPONSE;

#pragma pack(pop)

typedef struct {
  HMODULE Advapi;
  WMI_OPEN_BLOCK OpenBlock;
  WMI_EXECUTE_METHOD_W ExecuteMethod;
  WMI_CLOSE_BLOCK CloseBlock;
  HANDLE Block;
  const wchar_t **Instances;
  uint64_t Sequence;
} STATE;

static GUID gMemGuid = {
    0xa0c9f8de,
    0x0b71,
    0x42a8,
    {0xb9, 0x67, 0xe5, 0x38, 0xea, 0xcb, 0x6f, 0x21}};
static const wchar_t *gMemInstances[] = {
    L"ACPI\\PNP0C14\\Mem_0",
    L"ACPI\\PNP0C14\\SMMM_0",
    L"ACPI\\PNP0C14\\0_0",
    L"",
    NULL};

static STATE g;
static int gTraceRequests;

static void CloseRaw(void) {
  if (g.CloseBlock != NULL && g.Block != NULL) {
    g.CloseBlock(g.Block);
  }
  if (g.Advapi != NULL) {
    FreeLibrary(g.Advapi);
  }
  ZeroMemory(&g, sizeof(g));
}

static int OpenRaw(GUID *Guid, const wchar_t **Instances) {
  ULONG Status;

  CloseRaw();
  g.Advapi = LoadLibraryW(L"Advapi32.dll");
  if (g.Advapi == NULL) {
    return 0;
  }
  g.OpenBlock = (WMI_OPEN_BLOCK)GetProcAddress(g.Advapi, "WmiOpenBlock");
  g.ExecuteMethod =
      (WMI_EXECUTE_METHOD_W)GetProcAddress(g.Advapi, "WmiExecuteMethodW");
  g.CloseBlock = (WMI_CLOSE_BLOCK)GetProcAddress(g.Advapi, "WmiCloseBlock");
  if (g.OpenBlock == NULL || g.ExecuteMethod == NULL ||
      g.CloseBlock == NULL) {
    CloseRaw();
    return 0;
  }
  Status = g.OpenBlock(Guid, WMIGUID_EXECUTE, &g.Block);
  if (Status != ERROR_SUCCESS) {
    CloseRaw();
    return 0;
  }
  g.Instances = Instances;
  g.Sequence = GetTickCount64();
  return 1;
}

int Init(void) {
  return OpenRaw(&gMemGuid, gMemInstances);
}

void Close(void) {
  CloseRaw();
}

static void InitRequest(REQUEST *Request, uint32_t Command) {
  ZeroMemory(Request, REQUEST_SIZE);
  Request->Magic = REQ_MAGIC;
  Request->Command = Command;
  Request->Sequence = ++g.Sequence;
}

static int ExecuteStandalone(REQUEST *Request, RESPONSE *Response) {
  uint8_t Out[RESPONSE_SIZE];
  ULONG OutSize;
  ULONG Status;

  for (size_t Index = 0; g.Instances[Index] != NULL; Index++) {
    ZeroMemory(Out, sizeof(Out));
    OutSize = sizeof(Out);
    Status = g.ExecuteMethod(g.Block, g.Instances[Index], WMI_METHOD_ID,
                             REQUEST_SIZE, Request, &OutSize, Out);
    if (gTraceRequests) {
      printf("  command=%u sequence=%llu instance=\"%ls\" WMI=%lu out=%lu\n",
             Request->Command, Request->Sequence, g.Instances[Index],
             Status, OutSize);
      fflush(stdout);
    }
    if (Status == ERROR_SUCCESS) {
      if (OutSize < (ULONG)FIELD_OFFSET(RESPONSE, Data) ||
          OutSize > sizeof(Out)) {
        if (gTraceRequests) printf("  FAIL: invalid response length\n");
        return 0;
      }
      CopyMemory(Response, Out, sizeof(*Response));
      if (gTraceRequests) {
        printf("  magic=0x%llX firmware_status=0x%X command=%u sequence=%llu data=%u\n",
               Response->Magic, Response->Status, Response->Command,
               Response->Sequence, Response->DataSize);
        fflush(stdout);
      }
      if (Response->Magic != RESP_MAGIC ||
          Response->Command != Request->Command ||
          Response->Sequence != Request->Sequence ||
          Response->DataSize > RESPONSE_DATA_SIZE ||
          OutSize < (ULONG)FIELD_OFFSET(RESPONSE, Data) + Response->DataSize) {
        if (gTraceRequests) printf("  FAIL: invalid or stale response\n");
        return 0;
      }
      return 1;
    }
  }
  return 0;
}

static int Send(REQUEST *Request, RESPONSE *Response) {
  if (g.Block == NULL) {
    return 0;
  }
  ZeroMemory(Response, sizeof(*Response));
  return ExecuteStandalone(Request, Response);
}

int Ping(void) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;

  InitRequest(Request, CMD_PING);
  return Send(Request, &Response) && Response.Status == STATUS_OK;
}

int FindProcessByPid(uint32_t Pid, PROCESS_INFO *Process) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;

  InitRequest(Request, CMD_FIND_PROCESS_PID);
  Request->Arg1 = Pid;
  if (!Send(Request, &Response) || Response.Status != STATUS_OK ||
      Response.DataSize < sizeof(*Process)) {
    return 0;
  }
  CopyMemory(Process, Response.Data, sizeof(*Process));
  return 1;
}

int FindProcessByName(const char *Name, PROCESS_INFO *Process) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  size_t Size = strlen(Name) + 1;

  if (Size > RESPONSE_DATA_SIZE) {
    return 0;
  }
  InitRequest(Request, CMD_FIND_PROCESS_NAME);
  Request->DataSize = (uint32_t)Size;
  CopyMemory(Request->Data, Name, Size);
  if (!Send(Request, &Response) || Response.Status != STATUS_OK ||
      Response.DataSize < sizeof(*Process)) {
    return 0;
  }
  CopyMemory(Process, Response.Data, sizeof(*Process));
  return 1;
}

int TranslateVirt(uint32_t Pid, uint64_t Va, uint64_t *Pa) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;

  InitRequest(Request, CMD_TRANSLATE_VIRT);
  Request->Arg1 = Pid;
  Request->Arg2 = Va;
  if (!Send(Request, &Response) || Response.Status != STATUS_OK) {
    return 0;
  }
  *Pa = Response.Result;
  return 1;
}

int ReadPhys(uint64_t Address, void *Buffer, uint32_t Size) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  uint32_t Done = 0;

  while (Done < Size) {
    uint32_t Chunk = Size - Done;
    if (Chunk > RESPONSE_DATA_SIZE) {
      Chunk = RESPONSE_DATA_SIZE;
    }
    InitRequest(Request, CMD_READ_PHYS);
    Request->Arg1 = Address + Done;
    Request->Arg2 = Chunk;
    if (!Send(Request, &Response) || Response.Status != STATUS_OK ||
        Response.DataSize != Chunk) {
      return 0;
    }
    CopyMemory((uint8_t *)Buffer + Done, Response.Data, Chunk);
    Done += Chunk;
  }
  return 1;
}

int WritePhys(uint64_t Address, const void *Buffer, uint32_t Size) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  uint32_t Done = 0;

  while (Done < Size) {
    uint32_t Chunk = Size - Done;
    if (Chunk > RESPONSE_DATA_SIZE) {
      Chunk = RESPONSE_DATA_SIZE;
    }
    InitRequest(Request, CMD_WRITE_PHYS);
    Request->Arg1 = Address + Done;
    Request->DataSize = Chunk;
    CopyMemory(Request->Data, (const uint8_t *)Buffer + Done, Chunk);
    if (!Send(Request, &Response) || Response.Status != STATUS_OK) {
      return 0;
    }
    Done += Chunk;
  }
  return 1;
}

int ReadVirt(uint32_t Pid, uint64_t Address, void *Buffer, uint32_t Size) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  uint32_t Done = 0;

  while (Done < Size) {
    uint32_t Chunk = Size - Done;
    if (Chunk > RESPONSE_DATA_SIZE) {
      Chunk = RESPONSE_DATA_SIZE;
    }
    InitRequest(Request, CMD_READ_VIRT);
    Request->Arg1 = Pid;
    Request->Arg2 = Address + Done;
    Request->Arg3 = Chunk;
    if (!Send(Request, &Response) || Response.Status != STATUS_OK ||
        Response.DataSize != Chunk) {
      return 0;
    }
    CopyMemory((uint8_t *)Buffer + Done, Response.Data, Chunk);
    Done += Chunk;
  }
  return 1;
}

int WriteVirt(uint32_t Pid, uint64_t Address, const void *Buffer,
              uint32_t Size) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  uint32_t Done = 0;

  while (Done < Size) {
    uint32_t Chunk = Size - Done;
    if (Chunk > RESPONSE_DATA_SIZE) {
      Chunk = RESPONSE_DATA_SIZE;
    }
    InitRequest(Request, CMD_WRITE_VIRT);
    Request->Arg1 = Pid;
    Request->Arg2 = Address + Done;
    Request->DataSize = Chunk;
    CopyMemory(Request->Data, (const uint8_t *)Buffer + Done, Chunk);
    if (!Send(Request, &Response) || Response.Status != STATUS_OK) {
      return 0;
    }
    Done += Chunk;
  }
  return 1;
}

int FindModule(const PROCESS_INFO *Process, const char *Name,
               MODULE_INFO *Module) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  size_t Size = strlen(Name) + 1;

  if (Size > RESPONSE_DATA_SIZE) {
    return 0;
  }
  InitRequest(Request, CMD_FIND_MODULE);
  Request->Arg1 = Process->Pid;
  Request->DataSize = (uint32_t)Size;
  CopyMemory(Request->Data, Name, Size);
  if (!Send(Request, &Response) || Response.Status != STATUS_OK ||
      Response.DataSize < sizeof(*Module)) {
    return 0;
  }
  CopyMemory(Module, Response.Data, sizeof(*Module));
  return 1;
}

int FindKernelModule(const char *Name, MODULE_INFO *Module) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  size_t Size = strlen(Name) + 1;

  if (Size > RESPONSE_DATA_SIZE) {
    return 0;
  }
  InitRequest(Request, CMD_FIND_KERNEL_MODULE);
  Request->DataSize = (uint32_t)Size;
  CopyMemory(Request->Data, Name, Size);
  if (!Send(Request, &Response) || Response.Status != STATUS_OK ||
      Response.DataSize < sizeof(*Module)) {
    return 0;
  }
  CopyMemory(Module, Response.Data, sizeof(*Module));
  return 1;
}

int FindExport(const MODULE_INFO *Module, const char *Name,
               uint64_t *Address) {
  uint8_t In[REQUEST_SIZE];
  REQUEST *Request = (REQUEST *)In;
  RESPONSE Response;
  size_t NameSize = strlen(Name) + 1;
  uint32_t Size = (uint32_t)(sizeof(*Module) + NameSize);

  if (Size > RESPONSE_DATA_SIZE) {
    return 0;
  }
  InitRequest(Request, CMD_FIND_EXPORT);
  Request->DataSize = Size;
  CopyMemory(Request->Data, Module, sizeof(*Module));
  CopyMemory(Request->Data + sizeof(*Module), Name, NameSize);
  if (!Send(Request, &Response) || Response.Status != STATUS_OK) {
    return 0;
  }
  *Address = Response.Result;
  return 1;
}

int Dump(const MODULE_INFO *Module, DUMP_CALLBACK Callback, void *Context) {
  uint8_t Buffer[RESPONSE_DATA_SIZE];
  uint64_t Done = 0;

  if (Module == NULL || Module->Pid == 0 || Module->Base == 0 ||
      Module->Size == 0) {
    return 0;
  }
  while (Done < Module->Size) {
    uint64_t Address = Module->Base + Done;
    uint32_t Chunk = (uint32_t)(Module->Size - Done);
    if (Chunk > sizeof(Buffer)) {
      Chunk = sizeof(Buffer);
    }
    if (Chunk > 0x1000U - (uint32_t)(Address & 0xFFFU)) {
      Chunk = 0x1000U - (uint32_t)(Address & 0xFFFU);
    }
    if (!ReadVirt(Module->Pid, Address, Buffer, Chunk)) {
      ZeroMemory(Buffer, Chunk);
    }
    if (Callback != NULL && !Callback(Address, Buffer, Chunk, Context)) {
      return 0;
    }
    Done += Chunk;
  }
  return 1;
}

#ifndef API_ONLY
static int CheckRead(const char *Label, const uint8_t *Expected,
                     const uint8_t *Actual, uint32_t Size) {
  uint32_t Index;

  for (Index = 0; Index < Size; Index++) {
    if (Expected[Index] != Actual[Index]) {
      printf("FAIL: %s mismatch at +0x%X: expected=%02X actual=%02X\n",
             Label, Index, Expected[Index], Actual[Index]);
      return 0;
    }
  }
  printf("PASS: %s (%u bytes match)\n", Label, Size);
  return 1;
}

static int ReadOnlyMemoryTest(void) {
  SYSTEM_INFO Info;
  PROCESS_INFO Process;
  uint8_t Expected[1024];
  uint8_t Actual[sizeof(Expected)];
  uint8_t *Allocation = NULL;
  uint8_t *Sample;
  SIZE_T AllocationSize;
  DWORD OldProtect;
  DWORD Pid = GetCurrentProcessId();
  uint32_t Seed = Pid ^ (uint32_t)GetTickCount64();
  uint32_t Index;
  uint32_t Done;
  int Locked = 0;
  int Ok = 0;

  printf("Read-only SMM memory test: current process PID=%lu\n", Pid);
  printf("Checking ping...\n");
  fflush(stdout);
  if (!Ping()) {
    printf("FAIL: ping\n");
    return 0;
  }
  printf("PASS: ping\n");

  GetSystemInfo(&Info);
  if (Info.dwPageSize < sizeof(Expected)) {
    printf("FAIL: unsupported system page size\n");
    return 0;
  }
  AllocationSize = (SIZE_T)Info.dwPageSize * 2;
  Allocation = (uint8_t *)VirtualAlloc(NULL, AllocationSize,
                                      MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (Allocation == NULL) {
    printf("FAIL: VirtualAlloc error=%lu\n", GetLastError());
    return 0;
  }
  Sample = Allocation + Info.dwPageSize - 128;
  for (Index = 0; Index < sizeof(Expected); Index++) {
    Expected[Index] = (uint8_t)((Index * 73U) ^ (Index >> 3) ^ Seed);
  }
  /* Initialize only our own scratch allocation, then protect it from writes.
     All requests sent to firmware below are queries, translations or reads. */
  CopyMemory(Sample, Expected, sizeof(Expected));
  if (!VirtualProtect(Allocation, AllocationSize, PAGE_READONLY, &OldProtect)) {
    printf("FAIL: VirtualProtect error=%lu\n", GetLastError());
    goto Cleanup;
  }
  if (!VirtualLock(Allocation, AllocationSize)) {
    printf("FAIL: VirtualLock error=%lu (physical-read test requires resident pages)\n",
           GetLastError());
    goto Cleanup;
  }
  Locked = 1;
  printf("Sample VA=0x%llX size=%u page_size=%lu (read-only, locked)\n",
         (uint64_t)(uintptr_t)Sample, (unsigned)sizeof(Expected), Info.dwPageSize);

  printf("Locating current process through SMM...\n");
  fflush(stdout);
  if (!FindProcessByPid(Pid, &Process) || Process.Pid != Pid) {
    printf("FAIL: current-process lookup\n");
    goto Cleanup;
  }
  printf("PASS: process lookup PID=%u CR3=0x%llX\n", Process.Pid, Process.Cr3);

  printf("Reading 64 bytes through ReadVirt...\n");
  fflush(stdout);
  memset(Actual, 0, sizeof(Actual));
  if (!ReadVirt(Pid, (uint64_t)(uintptr_t)Sample, Actual, 64)) {
    printf("FAIL: ReadVirt (64 bytes)\n");
    goto Cleanup;
  }
  if (!CheckRead("virtual read", Expected, Actual, 64)) goto Cleanup;

  printf("Reading 1024 bytes across a page boundary through ReadVirt...\n");
  fflush(stdout);
  memset(Actual, 0, sizeof(Actual));
  if (!ReadVirt(Pid, (uint64_t)(uintptr_t)Sample, Actual, sizeof(Actual))) {
    printf("FAIL: ReadVirt (1024 bytes)\n");
    goto Cleanup;
  }
  if (!CheckRead("virtual read across pages and response chunks",
                 Expected, Actual, sizeof(Actual))) goto Cleanup;

  printf("Translating each page and reading through ReadPhys...\n");
  fflush(stdout);
  memset(Actual, 0, sizeof(Actual));
  for (Done = 0; Done < sizeof(Actual); Done += Index) {
    uint64_t Va = (uint64_t)(uintptr_t)(Sample + Done);
    uint64_t Pa;
    uint32_t PageRemaining = Info.dwPageSize - (uint32_t)(Va % Info.dwPageSize);
    Index = (uint32_t)sizeof(Actual) - Done;
    if (Index > PageRemaining) Index = PageRemaining;
    if (!TranslateVirt(Pid, Va, &Pa)) {
      printf("FAIL: TranslateVirt at +0x%X\n", Done);
      goto Cleanup;
    }
    if (Pa % Info.dwPageSize != Va % Info.dwPageSize) {
      printf("FAIL: translated address has inconsistent page offset\n");
      goto Cleanup;
    }
    printf("  VA=0x%llX PA=0x%llX bytes=%u\n", Va, Pa, Index);
    fflush(stdout);
    /* Translate separately: consecutive virtual pages need not be physically adjacent. */
    if (!ReadPhys(Pa, Actual + Done, Index)) {
      printf("FAIL: ReadPhys at +0x%X\n", Done);
      goto Cleanup;
    }
  }
  if (!CheckRead("translated physical read", Expected, Actual, sizeof(Actual)))
    goto Cleanup;
  Ok = 1;

Cleanup:
  if (Locked) VirtualUnlock(Allocation, AllocationSize);
  VirtualFree(Allocation, 0, MEM_RELEASE);
  printf("%s: read-only memory test\n", Ok ? "PASS" : "FAIL");
  return Ok;
}

int wmain(int argc, wchar_t **argv) {
  if (argc == 1 || (argc == 2 && _wcsicmp(argv[1], L"ping") == 0)) {
    int Ok = Init() && Ping();
    printf("%s\n", Ok ? "pong" : "failed");
    Close();
    return Ok ? 0 : 1;
  }
  if (argc == 2 && _wcsicmp(argv[1], L"readtest") == 0) {
    int Ok;
    gTraceRequests = 1;
    if (!Init()) {
      printf("FAIL: could not initialize WMI transport\n");
      Close();
      return 1;
    }
    Ok = ReadOnlyMemoryTest();
    Close();
    return Ok ? 0 : 1;
  }
  printf("Usage: Client.exe [ping|readtest]\n");
  return 1;
}
#endif
