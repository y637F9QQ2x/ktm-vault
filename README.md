# ktm-vault

ktm-vault stores and retrieves arbitrary data in volatile KTM (Kernel Transaction Manager) kernel objects. The transaction Description field holds the payload in kernel pool memory, and cross-process retrieval uses UOW GUIDs as rendezvous keys, with no file I/O at any step.

## Primitive chain

This BOF chains five under-documented behaviors in the Windows KTM subsystem to store and retrieve arbitrary data entirely within kernel pool memory, with no file system artifacts:

1. `NtCreateTransactionManager` with `TRANSACTION_MANAGER_VOLATILE` (`CreateOptions=1`) and a NULL `LogFileName` creates an in-memory-only TM object in kernel pool. No CLFS log file is created and no disk I/O occurs.

2. `NtCreateResourceManager` under the volatile TM creates the required RM object to host transactions.

3. `NtCreateTransaction` with a caller-chosen UOW GUID stores the GUID at `KTRANSACTION+0xb0`. This GUID is the rendezvous key for cross-process retrieval.

4. `NtSetInformationTransaction(TransactionPropertiesInformation, class=1)` writes payload into the Description field stored in kernel pool via `TmpSetTransactionProperties`. For capacity scaling, N transactions are created with 64 bytes each, indexed by UOW GUID suffix. Total capacity: 16 KB across 256 chunks.

5. Cross-process retrieval: `NtOpenTransaction` with `TmHandle=NULL` searches all transaction managers globally by UOW GUID. Two unrelated processes rendezvous via a 16-byte GUID without handle inheritance, named objects, or any traditional IPC mechanism. The receiver calls `NtQueryInformationTransaction(TransactionPropertiesInformation)` to extract the Description. `NtRollbackTransaction` + `NtClose` frees all kernel objects and associated pool allocations.

The entire lifecycle uses only KTM transaction handles and kernel pool memory. The OPSEC tables below list each event type checked.

## Usage

Three modes of operation, selected by the first argument:

### Store (mode 1)

Write data into volatile KTM kernel objects.

```
bof_exec ktm_vault.x64.o 1 <base-guid> <payload>
inline-execute ktm_vault.x64.o 1 <base-guid> <payload>
```

Arguments (packed):
- `short 1` - store mode
- `binary <16-byte GUID>` - base UOW GUID (rendezvous key)
- `binary <payload>` - data to store (max 16,384 bytes, 64 bytes per chunk)

### Retrieve (mode 2)

Read data back from KTM kernel objects, from any process on the same host.

```
bof_exec ktm_vault.x64.o 2 <base-guid>
inline-execute ktm_vault.x64.o 2 <base-guid>
```

Arguments (packed):
- `short 2` - retrieve mode
- `binary <16-byte GUID>` - same base UOW GUID used during store

### Cleanup (mode 3)

Roll back all chunk transactions and release kernel objects.

```
bof_exec ktm_vault.x64.o 3 <base-guid>
inline-execute ktm_vault.x64.o 3 <base-guid>
```

Arguments (packed):
- `short 3` - cleanup mode
- `binary <16-byte GUID>` - same base UOW GUID

### CNA example (Cobalt Strike)

```
sub ktm_vault_store {
    local('$barch $handle $data $guid $args');
    $barch = barch($1);
    $handle = openf(script_resource("ktm_vault. $+ $barch $+ .o"));
    $data = readb($handle, -1);
    closef($handle);

    $guid = pack("H*", $2);     # 32 hex chars -> 16 bytes
    $args = bof_pack($1, "sb", 1, $guid);
    $args = bof_pack($1, "sbb", 1, $guid, $3);
    beacon_inline_execute($1, $data, "go", $args);
}
```

## Build

Requires MinGW-w64 (x86_64 cross-compiler). Tested with GCC 14.x on MSYS2.

```
make
```

The build produces `ktm_vault.x64.o` (stripped COFF object, approximately 6 KB).

Verification:

```
make verify
```

Checks for CRT helper relocations, DFR symbols, and sensitive strings in the binary.

## Supported Windows versions

| Version | Build | Status |
|---|---|---|
| Windows 10 1607+ | All builds | Supported |
| Windows 11 GA (21H2 - 24H2) | 22000 - 26100 | Supported |
| Windows 11 Insider Preview | 29728 | Tested |
| Windows Server 2016+ | All builds | Supported |

KTM is present in all modern Windows builds. On builds 29728+, transactions are created under the default Transaction Manager (the volatile TM path was restricted by the kernel). Transaction handles are intentionally kept open in the host process for persistence. The operator MUST run cleanup (mode 3) before the host process exits.

Data is accessible via `NtOpenTransaction` by GUID as long as the host process (beacon) is running. If the host process exits without cleanup, all stored data is lost because transaction handles are auto-closed, triggering kernel-side auto-rollback.

## OPSEC profile

### Syscall discipline

All NT syscalls are dispatched via indirect syscall with Hell's Hall (combined Hell's Gate + Tartarus Gate) SSN resolution. The `syscall; ret` gadget executes from a legitimate address within ntdll. Return-address spoofing is applied to all calls via `spoof.h`.

### Module and export resolution

Modules (ntdll.dll, kernelbase.dll) and all exports are resolved via PEB `InMemoryOrderModuleList` walk with DJB2 hash comparison. Zero plaintext module names or function names exist in the binary. No DFR symbols (`NTDLL$...`) are present in the COFF symbol table. The object is stripped with `objcopy --strip-unneeded`.

### Binary strings

The `.rdata` section contains only terse error codes (`no args`, `no guid`, `no data`, `too large`, `bad mode`, `module`, `resolve`, `s1`-`s5`, `r0`-`r2`) and compact format strings for chunk count output. No API names, DLL names, tool prefixes, or descriptive error text.

## Telemetry

### ETW-TI kernel events generated

None. The KTM API surface (`NtCreateTransactionManager`, `NtCreateResourceManager`, `NtCreateTransaction`, `NtSetInformationTransaction`, `NtQueryInformationTransaction`, `NtOpenTransaction`, `NtRollbackTransaction`, `NtClose`) does not trigger any of the monitored ETW-TI event types:

| ETW-TI Event | Triggered | Reason |
|---|---|---|
| `ALLOCVM_REMOTE` | No | No remote memory allocation |
| `WRITEVM_REMOTE` | No | No remote memory write |
| `PROTECTEXECVM` | No | No memory protection changes |
| `SetContextThread` | No | No thread context manipulation |
| `QueueApcThread` | No | No APC queuing |
| `MapViewRemote` | No | No section mapping |
| `OPEN_PROCESS` | No | No process handle opened |
| `OPEN_THREAD` | No | No thread handle opened |

### Minifilter IRPs generated

None. The volatile TM is created with `LogFileName=NULL` and `TRANSACTION_MANAGER_VOLATILE`. No CLFS log file is created, and no `IRP_MJ_CREATE`, `IRP_MJ_WRITE`, or `IRP_MJ_READ` is issued. The data lifecycle exists in kernel pool memory only.

### Kernel callbacks triggered

| Callback | Triggered | Notes |
|---|---|---|
| `ObRegisterCallbacks` | No | Only supports Process and Thread object types. KTM object types (TmTm, TmTx, TmRm, TmEn) are not covered |
| `PsSetCreateProcessNotifyRoutine` | No | No process creation |
| `PsSetCreateThreadNotifyRoutine` | No | No thread creation |
| `PsSetLoadImageNotifyRoutine` | No | No image loading |
| `CmRegisterCallbackEx` | No | No registry operations |

### Handle access masks used

| Object type | Access mask | Notes |
|---|---|---|
| TmTm (Transaction Manager) | `TRANSACTIONMANAGER_CREATE_RM \| TRANSACTIONMANAGER_QUERY_INFORMATION` | Minimum required for RM creation |
| TmRm (Resource Manager) | `RESOURCEMANAGER_ENLIST` | Minimum for transaction enlistment |
| TmTx (Transaction, store) | `TRANSACTION_SET_INFORMATION \| TRANSACTION_QUERY_INFORMATION \| TRANSACTION_ROLLBACK` | Required for Description write and later cleanup |
| TmTx (Transaction, retrieve) | `TRANSACTION_QUERY_INFORMATION` | Read-only, minimum mask |
| TmTx (Transaction, cleanup) | `TRANSACTION_QUERY_INFORMATION \| TRANSACTION_ROLLBACK` | Required for rollback |

All access masks are KTM-specific rights. No `PROCESS_*` or `THREAD_*` access masks are requested at any point.

### User-mode hook status

All NT API calls go through indirect syscall dispatch (Hell's Hall + gadget in ntdll). User-mode inline hooks on ntdll stubs are not hit. Return-address spoofing is applied to all syscall invocations.

### Known detection vectors

#### KTM-specific ETW provider

The `Microsoft-Windows-KTM` ETW provider (if enabled) can log transaction creation, rollback, and other KTM lifecycle events. This provider is not commonly enabled by EDR products but is available for targeted investigation.

#### Kernel ETW call stack collection

Elastic's kernel ETW call stack collection (2025-2026) captures the user-mode call stack at the kernel boundary for syscalls. Even with indirect syscall dispatch, the return address originates from ntdll but the deeper frames may reveal non-image-backed memory (the BOF's MEM_PRIVATE heap region). This applies to all BOFs structurally and is not specific to this BOF.

#### Process Monitor / ETW tracing

A Process Monitor trace with the "Show advanced events" filter, or a targeted ETW session, can observe the `NtCreateTransactionManager` and related syscalls. This requires active, targeted monitoring.

#### Kernel pool forensics

Volatility or similar memory forensics tools can enumerate KTM objects in kernel pool. The `KTRANSACTION` objects with their UOW GUIDs and Description fields are visible to kernel memory analysis. This requires post-incident memory acquisition.

#### BOF memory provenance

The BOF code itself runs from MEM_PRIVATE (beacon heap), which is flagged as anomalous by memory scanners (Moneta, Patriot, vmemscan). This is a structural property of all BOFs, not specific to this one.

### Known Sigma rules / detection logic

No known public Sigma rules specifically target KTM object abuse for data storage or cross-process communication. The KTM API surface is not part of standard EDR telemetry collection.

Potential custom detection logic that could be authored:

#### Volatile TM creation frequency

Processes that create volatile Transaction Manager objects are uncommon outside database and transactional workloads. A detection rule correlating `NtCreateTransactionManager` with `TRANSACTION_MANAGER_VOLATILE` from non-database processes would narrow the field, but requires kernel ETW or a custom minifilter.

#### High transaction count from a single process

Creating many transactions with sequential UOW GUIDs in a short window could be a signal, but only with KTM-specific telemetry enabled.

#### UOW GUID pattern analysis

The indexed GUID scheme (incrementing Data4[6..7]) produces a recognizable sequential pattern if KTM object enumeration is performed during analysis.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
