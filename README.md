# DirectIo64.sys: Multiple Vulnerabilities in PassMark's Signed Kernel Driver

`DirectIo64.sys` is a signed kernel helper driver shipped with PassMark's PerformanceTest, BurnInTest, and OSForensics. In the builds up to and including PerformanceTest 11.1 build 1008, the driver created its device object with no explicit security descriptor, so Windows applied a permissive default ACL to it. Through a handle to that device it exposed a set of effectively unauthenticated kernel-level primitives. Which callers can actually obtain such a handle matters, and is covered under Reachability below.

This advisory covers nine findings in the driver. All nine are fixed in the b1012 update.

Proof-of-concept code for the individual findings will be added to this repository within a short time.


---

## The primitives

Through a handle to the device object, a caller can reach:

- arbitrary physical memory read,
- arbitrary physical memory write (behind a hard-coded key and a bypassable check),
- a single-bit physical write usable as a kernel code-patch primitive,
- unrestricted MSR read and zero-write,
- unrestricted PCI configuration space read and write,
- unrestricted x86 I/O port read and write,
- a crash-dump-format image of all physical memory, with a KASLR-defeating header, to a file, and
- a dump of all physical RAM to a file.

Chained, the physical read and physical write allows escalation to `NT AUTHORITY\SYSTEM` (demonstrated on Windows 11 24H2). The precondition that matters is an open handle to the device. See below

## Reachability

Whether an unprivileged process can open the device is governed by two facts:

- The device's default ACL (Finding 1) places no restriction on who may open it.
- Since build b1005, however, the PassMark applications open the device with an **exclusive** handle while they run, which blocks any other process from opening it at the same time.

So a separate unprivileged process does **not** gain access merely because a PassMark product is running; the running product holds the device. An unprivileged process reaches these primitives in one of two situations: (a) the driver is loaded as a service that does not hold the device open, for example loaded standalone, which is how the proof-of-concept chain below is run; or (b) code already running inside a process that holds the device handle reuses it. The permissive ACL is what allows the open in either case; the exclusive handle is an application-level mitigation, not a fix to the driver, which is why the b1012 SDDL change was still needed.

## Why this matters on a signed driver

Microsoft might not agree on this since admin->Kernel apparently isn't a security boundary. I disagree. The boundary that matters on Windows is not administrator versus standard user when we're talking about kernel driver attacks; it is user mode versus kernel mode. Windows enforces driver signing and isolates kernel memory precisely because the whole security model (tokens, process isolation, credential storage, endpoint protection) runs in the kernel. A signed, non-blocklisted driver that hands arbitrary kernel read/write to user-mode code lets any process, whatever its token, read the SAM and SECURITY hives and LSASS (when Virtualization-Based Security is disabled), tamper with or disable endpoint protection by corrupting its kernel structures, and persist through kernel patching. That is the classic bring-your-own-vulnerable-driver (BYOVD) risk, and in these builds the driver enforced no access control of its own on that capability (see Reachability for the conditions under which an unprivileged process obtains a handle).

---

## Affected software

| | |
|---|---|
| Driver | `DirectIo64.sys` |
| Affected SHA-256 | `b147a26dad59d9109710798b033ec3504a799f02e4356a358d6e32fdf7841b4a` |
| Affected products | PerformanceTest 11.1 up to and including build 1008, and the matching BurnInTest and OSForensics builds that shipped the same driver |
| Fixed in | The b1012 DirectIO update: PerformanceTest 11.1 b1013, BurnInTest 11.1 b1001, OSForensics 11.1 b1016 |

The b1012 update makes the device object administrator-only and puts the privileged write primitives behind a signature check, closing all nine findings. All IOCTL codes, function addresses, and RVAs below refer to the affected driver identified by the SHA-256 above.

## CVE mapping

Finding 2 was independently assigned CVE-2025-52347 by another researcher (https://github.com/netero1010/Vulnerability-Disclosure/tree/main/CVE-2025-52347), published while this analysis was in progress, and is credited to them here, not claimed as mine.
Finding 5 is an incomplete-remediation follow-up to CVE-2020-15480 and now carries its own ID. The eight new IDs below were assigned by VulnCheck as CNA.

| Finding | Component | CWE | CVSS 3.1 | CVE |
|---|---|---|---|---|
| F1 Missing device security descriptor | `DriverEntry` / `IoCreateDevice` | CWE-732 | 7.8 | CVE-2026-80112 |
| F2 Arbitrary physical memory read | IOCTL `0x8011E044` (Flag 0) | CWE-125 / CWE-200 | 5.5 | CVE-2025-52347 |
| F3 Arbitrary physical bit-clear | IOCTL `0x8011E0A0` | CWE-787 / CWE-782 | 7.1 | CVE-2026-80113 |
| F4 Physical write bypass (hard-coded key) | IOCTL `0x8011E044` (Flag 1) | CWE-321 | 7.8 | CVE-2026-80114 |
| F5 Unrestricted MSR read + zero-write | IOCTL `0x8011E060` / `0x8011E074` | CWE-782 | 6.1 | CVE-2026-80115 |
| F6 Unrestricted PCI config read/write | IOCTL `0x8011E0A4` / `0x8011E0A8` | CWE-782 | 7.8 | CVE-2026-80116 |
| F7 Unrestricted I/O port read/write | IOCTL `0x8011E050` / `0x8011E04C` | CWE-782 | 7.1 | CVE-2026-80117 |
| F8 Physical memory crash dump + NULL deref | IOCTL `0x8011E080` | CWE-476 / CWE-73 / CWE-497 | 7.1 | CVE-2026-80118 |
| F9 Full physical RAM dump to file | IOCTL `0x8011E084` | CWE-73 / CWE-497 | 7.8 | CVE-2026-80119 |

All driver findings share the CVSS stem `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/`.

## Analysis approach

The driver was reverse-engineered statically in Ghidra and Binja through normal kernel driver analysis: locate the `IRP_MJ_DEVICE_CONTROL` dispatcher, enumerate the IOCTL handlers behind it, decompile each, and trace caller-controlled input from the IRP to its privileged sink (physical map, MSR access, PCI or port access, file write). Each finding was then verified on a live Windows 11 24H2 VM, by probing the device DACL from a non-administrator token and running proof-of-concept code against the loaded driver.

---

## Finding 1: Missing explicit security descriptor on the device object

- **Component:** `DriverEntry` (PE entry point `0x14000a000`); device created by `IoCreateDevice` in `FUN_140002050`
- **CWE-732:** Incorrect Permission Assignment for Critical Resource
- **CVSS:** 7.8 (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`)

The driver creates its device object with `IoCreateDevice` and no security descriptor, rather than `IoCreateDeviceSecure` with an explicit SDDL. Windows therefore applies its default device ACL, which places no restriction on who may open a handle to the device. Every other driver finding depends on this permissive ACL: it is the access-control gate that should have stopped unprivileged callers from reaching the IOCTLs. (Whether a given process can open the device in practice also depends on it not being held open exclusively by a running product; see Reachability.) This is the root cause, and it is what the b1012 SDDL change fixes.

## Finding 2: Arbitrary physical memory read

- **Component:** IOCTL `0x8011E044` with Flag 0; handler `FUN_1400035e4`
- **CWE-125 / CWE-200**
- **CVSS:** 5.5 (`C:H/I:N/A:N`)
- **CVE-2025-52347**

The driver's primary IOCTL takes a physical address and size and returns a mapping the caller can read. With Flag 0 there is no authentication and no validation of the address; the MAC and Vendor-ID checks in the driver gate only the write path (Flag 1). Physical memory holds the kernel, every process, and, on systems without VBS/Credential Guard, credential material (the LSASS working set, registry hive contents, BitLocker volume master keys where not TPM-sealed). Reads go through the driver rather than a Windows API so they don't surface to API-based monitoring. No VBS/VTL1 bypass is claimed.

## Finding 3: Arbitrary physical bit-clear

- **Component:** IOCTL `0x8011E0A0`; handler `FUN_140002284`
- **CWE-787 / CWE-782**
- **CVSS:** 7.1 (`C:N/I:H/A:H`)

This IOCTL takes a 64-bit physical address and a bit index (0 to 3) and clears that bit at the target location via `MmMapIoSpace`. The only validation is the bit-index range; the physical address is unchecked. A single cleared bit in the right kernel location is a code and data patch primitive: it can flip an instruction byte, alter a page-table entry (bit 0 controls present, bit 1 controls write), or change a kernel data value. In the escalation chain it flips one bit in the driver's own code to disable the write-path check described in Finding 4.

## Finding 4: Physical memory write bypass (hard-coded MAC key and Vendor-ID bypass)

- **Component:** IOCTL `0x8011E044` with Flag 1; write path `FUN_1400035e4`; MAC verifier `FUN_140001000`
- **CWE-321** (hard-coded cryptographic key)
- **CVSS:** 7.8 (`C:H/I:H/A:H`)

The same IOCTL provides writable mappings when Flag is set to 1. Two checks are meant to prevent arbitrary writes, and both fall.

**Check A, keyed-MAC authentication.** The driver expects a 16-byte tag computed as `MD5(key || request_header)`, a keyed prefix-MAC, not HMAC. The 8-byte key is a hard-coded immediate in `FUN_140001000`:

```
0x9B 0x49 0x18 0xFC 0xCD 0x5C 0xEA 0xD2
```

Anyone with the publicly distributed driver can recover this key and compute valid tags. The hard-coded key alone defeats the authentication. (The prefix-MAC construction is additionally length-extension-weak; academic once the key is public, but the correct fix, HMAC-SHA-256 with a provisioned key, resolves both.)

**Check B, Vendor-ID check.** The write path also requires the first dword of the target page to read as a PCI Vendor ID of `0x8086` (Intel) or `0x1022` (AMD), compared at RVA `0x3651` to `0x3663`.

Both checks live in one validation block that the driver enters only when the request's Flag byte is non-zero. Entry is gated by a single instruction at RVA `0x3601`, `cmp byte ptr [rcx+0x2C], sil`, with `sil` zeroed just before it. On a read the following `jz` is taken and the block is skipped; on a write, execution falls through and runs the MAC verifier, a size check, `MmMapIoSpace`, then the Vendor-ID compare.

The bit-clear IOCTL (Finding 3) clears bit 2 of the `0x2C` displacement byte of that gating instruction, changing it to `0x28`. The instruction then reads `[rcx+0x28]`, a byte in the request's output field that a fresh request leaves zero. With `sil` also zero, the comparison is `0 == 0`, the `jz` is always taken, and the driver skips the entire validation block for every write. One bit, cleared once, removes all write-path authentication. Combined with Finding 2, the result is full kernel read/write from user mode, equivalent to a live kernel debugger, with no special privilege.

## Finding 5: Unrestricted MSR read and zero-write

- **Component:** IOCTL `0x8011E060` (read any MSR), `0x8011E074` (write zero to any MSR); dispatched from `FUN_1400010c0`
- **CWE-782**
- **CVSS:** 6.1 (`C:L/I:N/A:H`)
- Incomplete-remediation follow-up to **CVE-2020-15480**

MSRs are privileged CPU control registers with no legitimate user-mode access path. The read IOCTL rejects two MSRs but permits all others, including `IA32_GS_BASE` (the KPCR pointer used to navigate kernel structures in the chain). The zero-write IOCTL applies no blocklist and will write zero to any MSR. Zeroing `IA32_LSTAR` (`0xC0000082`, the syscall entry) crashes the machine on the next system call; zeroing `IA32_EFER` (`0xC0000080`) clears long-mode-enable and faults the processor. Any caller reaching this IOCTL has a reliable single-call crash against several control registers.

## Finding 6: Unrestricted PCI configuration space read/write

- **Component:** IOCTL `0x8011E0A4` (read), `0x8011E0A8` (write); dispatched from `FUN_1400010c0`
- **CWE-782**
- **CVSS:** 7.8 (`C:H/I:H/A:H`), assuming DMA reaches RAM (IOMMU/VT-d off or unenforced)

Both IOCTLs take bus, device, function, offset, and value with no restriction on which device or register is accessed. An attacker can set the Bus Master enable bit on a DMA-capable device and have it read and write system RAM directly, bypassing software memory protections where an IOMMU is not strictly enforced. The same access supports denial of service (for example clearing a storage controller's PCI command register) and BAR remapping. On IOMMU-enforced systems the DMA-to-RAM path is constrained and the practical impact is lower.

## Finding 7: Unrestricted I/O port read/write

- **Component:** IOCTL `0x8011E050` (read), `0x8011E04C` (write); dispatched from `FUN_1400010c0`
- **CWE-782**
- **CVSS:** 7.1 (`C:N/I:H/A:H`)

The x86 I/O port space is normally removed from user mode. These IOCTLs expose the full 16-bit port space with no validation. Writing `0xFE` to port `0x64` (the PS/2 controller) triggers an immediate CPU reset; writing to port `0xCF9` performs a hard reset. Beyond denial of service, port access reaches the real-time clock, interrupt configuration, and CMOS, some of which persists across reboots.

## Finding 8: Physical memory crash dump and NULL pointer dereference

- **Component:** IOCTL `0x8011E080`; handler `FUN_1400022f8`
- **CWE-476** (NULL deref), **CWE-73** (external control of file path), **CWE-497** (exposure of sensitive system information to an unauthorized control sphere)
- **CVSS:** 7.1 (`C:H/I:H/A:N`)

The handler takes a Unicode file path and writes a WinDbg-format `PAGEDU64` crash dump of **all physical memory** to it, in SYSTEM context, with no caller-identity check. It is not a walk of `PsLoadedModuleList`. Measured on Windows 11 24H2 build 26100.8246: a standard user in `BUILTIN\Users`, refused `ACCESS_DENIED` creating the target file directly, handed the driver the same path and got back a 8,566,857,728 byte file against 8,566,849,536 bytes of installed RAM, a difference of exactly `0x2000`, one dump header. `DumpType` is 1, a full dump. A 32-byte marker held in memory by a live `NT AUTHORITY\SYSTEM` process was recovered from that dump at file offset `0x23F432AA`.

The `0x2000` header discloses live kernel pointers: `PsLoadedModuleList`, `PsActiveProcessHead` and `PfnDatabase`. Subtracting the PDB RVAs from the first two yields the `ntoskrnl` load base, so the header defeats KASLR on its own. `DirectoryTableBase` at `+0x10` is written as zero, which is why WinDbg opens the file as a complete dump and then fails initialisation with `Invalid directory table base value 0x0`. The disclosure does not depend on WinDbg; the marker recovery above is a raw byte scan.

Before dumping, the handler calls `FUN_140003f6c` to locate `KDDEBUGGER_DATA64`. That routine scans the first `0x60` bytes of `KdSystemDebugControl` for `cmp byte ptr [rip+disp32], imm8`, needs two matches, and returns 0 on any of three failure paths. The caller never checks:

```nasm
140002448  call  FUN_140003f6c
14000244D  mov   rdi, rax
140002450  mov   rcx, [rax+0xC0]   ; dereference, no test rax, rax first
140002457  mov   rdx, [rcx]
```

`FUN_1400022f8` carries no exception handler (`UNWIND_INFO` flags 0) and the dispatcher's only SEH scope covers RVA `0x1C71` to `0x1C86`, so nothing catches the fault.

The byte pattern the locator scans for is present, with four matches, in every 24H2 kernel tested: 26100.1742, 26100.8246, 26100.8875 and 26100.9168. The locator therefore resolves on 24H2, and on 26100.8246 the dump ran to completion with no bugcheck. The unchecked dereference is real, but no shipping build is known to take one of the three failure paths, so the crash follows from the locator failing, not from any particular Windows version.

**Memory Integrity provides no mitigation.** Re-tested on the same 26100.8246 machine with HVCI running (`VirtualizationBasedSecurityStatus` 2, `SecurityServicesRunning` 2): the signed driver loads, and a standard user in `BUILTIN\Users` at medium integrity still drove it to write the full 7.98 GiB `PAGEDU64` dump. The reboot re-randomised the kernel and the header leaked the new base anyway, `PsLoadedModuleList` `0xFFFFF803A18F5150` and `PsActiveProcessHead` `0xFFFFF803A1905980` both resolving to `0xFFFFF803A0A00000`. That is what HVCI is for. It enforces code integrity from VTL1, and nothing in this finding forges or runs unsigned kernel code.

## Finding 9: Complete physical RAM dump to an attacker-controlled file

- **Component:** IOCTL `0x8011E084`; handler `FUN_1400028b4`
- **CWE-73 / CWE-497**
- **CVSS:** 7.8 (`C:H/I:H/A:H`)

A separate IOCTL and a separate handler from Finding 8. Both write physical memory; this one writes a flat image with no dump header and no `KDDEBUGGER_DATA64` lookup, so it carries neither the header disclosure nor the unchecked dereference. The handler takes a Unicode path and writes every physical page in every physical memory range to that file. It calls `MmGetPhysicalMemoryRanges()` and, for each page, maps `\Device\PhysicalMemory` with `ZwMapViewOfSection` and writes it out. There is no live kernel patching, so it is reliable on current Windows including 24H2. The only guard is an input-length check under 32768 bytes; the path goes straight to `ZwCreateFile` in kernel mode with no canonicalisation or path-traversal filter, and the write runs in SYSTEM context so the user-mode ACL on the destination does not apply.

```c
file_handle = ZwCreateFile(user_path, FILE_WRITE_DATA | SYNCHRONIZE, ...)
section_handle = ZwOpenSection(L"\\Device\\PhysicalMemory", SECTION_MAP_READ)
ObReferenceObjectByHandle(section_handle, ..., ObjectType=NULL, KernelMode, ...)
for each range in MmGetPhysicalMemoryRanges():
    for each 0x1000-byte page in range:
        ZwMapViewOfSection(...)
        ZwWriteFile(file_handle, mapped_va, 0x1000)
        ZwUnmapViewOfSection(...)
```

A single call produces a full physical RAM image at any path the caller chooses, including `\Device\NamedPipe\...` for in-memory exfiltration. On a system without VBS/Credential Guard the image contains the LSASS working set (NT hashes, Kerberos tickets), cryptographic-provider working sets, BitLocker volume master keys where not TPM-sealed, and the memory of every running process.

## The escalation chain

On an affected build (demonstrated on Windows 11 24H2), the primitives **may** chain into a full standard-user to `NT AUTHORITY\SYSTEM` escalation. The standalone proof-of-concept runs as a standard-user process against the driver already loaded as a service (which needs admin) that does not hold the device open exclusively (it loads the driver as a service named `DirectIo64`; see Reachability). Therefore, this chain isn't necessarily unprivileged user -> SYSTEM because you still need the driver loaded. As a BYOVD target where you already have admin, this will work. The steps are:

1. Read `IA32_GS_BASE` via the MSR read IOCTL (F5) to obtain the KPCR.
2. Scan the firmware-reported physical RAM ranges via the read IOCTL (F2) to locate the System and the caller's own `EPROCESS` (using `KPROCESS.DirectoryTableBase` as CR3 and walking `ActiveProcessLinks`).
3. Defeat the write-path gates with the unauthenticated bit-clear (F3) and the recovered hard-coded MAC key (F4), yielding arbitrary physical writes.
4. Overwrite the caller's `EPROCESS.Token` with the System token, spawn a SYSTEM shell, and restore the patched bytes.

---

## Changes

2026-09-04: Finding 8 rewritten against the affected binary. The handler writes a crash-dump-format image of all physical memory, not a dump of loaded kernel modules, and the crash follows from the locator failing rather than from any particular Windows build. Rescored to 7.1. HVCI re-test added.
