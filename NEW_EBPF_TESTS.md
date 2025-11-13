# New eBPF Tests Added to LISA

This document summarizes the 7 new eBPF tests that were added to the LISA testing framework, matching the functionality from `ebpf_loader_test.cpp`.

## Summary

**Total Tests Added:** 7 new test methods  
**File Modified:** `microsoft/testsuites/bpf/ebpf_loader.py`  
**Original Test Count:** 6 tests  
**New Total:** 13 tests  

All new tests follow the existing LISA test format with proper:
- `@TestCaseMetadata` decorators
- Comprehensive docstrings
- Step-by-step test logic
- Proper cleanup procedures
- Logging and assertions

## New Tests

### 1. verify_ebpf_user_authentication
**Priority:** 2  
**Reference:** Lines 1600-1620 in ebpf_loader_test.cpp  
**Atomic Counters:** `userauth_success_count`, `userauth_failure_count`

**Purpose:** Validates eBPF user authentication monitoring via PAM uprobe events.

**Test Steps:**
1. Starts SSH server if not running
2. Installs `sshpass` for password-based SSH testing
3. Creates temporary test user (`tmp-ebpf-user`) with password
4. Performs successful SSH authentication
5. Performs failed authentication with wrong password
6. Performs failed authentication with unknown user
7. Cleans up test user

**Validates:**
- PAM authentication events are captured
- Successful authentication attempts tracked
- Failed authentication attempts tracked
- Event data includes user, terminal, and host information

---

### 2. verify_ebpf_namespace_events
**Priority:** 2  
**Reference:** Line 49 in ebpf_loader_test.cpp (`namespace_event_enriched_count`)  
**Atomic Counter:** `namespace_event_enriched_count`

**Purpose:** Validates eBPF namespace event monitoring.

**Test Steps:**
1. Creates C program using `unshare(CLONE_NEWPID)`
2. Forks child process to create new PID namespace
3. Executes commands in new namespace
4. Also tests with `unshare` command directly
5. Monitors namespace creation and switching

**Validates:**
- Namespace creation events captured
- Namespace switching events monitored
- Events enriched with namespace IDs
- Different namespace types tracked (PID, network, mount)

---

### 3. verify_ebpf_tamper_protection
**Priority:** 2  
**Reference:** Lines 1129-1160 in ebpf_loader_test.cpp (`event_type_tamper`)  
**Atomic Counters:** `kill_tamper_count`, `expected_kill_tamper_count`

**Purpose:** Validates eBPF tamper protection event detection.

**Test Steps:**
1. Creates protected test file
2. Starts long-running protected process
3. Attempts to kill protected process (TERM and KILL signals)
4. Attempts to modify protected file (append, delete, rename)
5. Monitors all tamper protection triggers

**Validates:**
- Attempts to modify protected files detected
- Kill attempts on protected processes tracked
- Tamper events contain correct paths and PIDs
- Event counts match expected protection triggers

---

### 4. verify_ebpf_stdout_extraction
**Priority:** 2  
**Reference:** Lines 1048-1052 in ebpf_loader_test.cpp  
**Global Counter:** `stdout_path_extracted`  
**Validation:** `stdout_type == 0x8000` (S_IFREG - Regular file)

**Purpose:** Validates stdout file descriptor path extraction.

**Test Steps:**
1. Executes `ls -larth > output.txt` to redirect stdout
2. Performs multiple stdout redirections to different files
3. Tests append redirection (`>>`)
4. Verifies file descriptor to filename mapping
5. Confirms files created with expected content

**Validates:**
- Stdout redirection to files detected
- File descriptor to filename mapping works
- `stdout_type` correctly identified as regular file
- `stdout_path_extracted` counter increments

---

### 5. verify_ebpf_long_path_truncation
**Priority:** 2  
**Reference:** Lines 1045-1047, `create_long_dentry_path()` in ebpf_loader_test.cpp  
**Global Counter:** `truncated_long_process_path_count`

**Purpose:** Validates handling of very long file paths (70+ directory levels).

**Test Steps:**
1. Creates deeply nested directory structure (75 levels attempted, fallback to 50)
2. Creates and compiles C program in deep path
3. Executes program from extremely long path
4. Also tests with shell scripts in long paths
5. Monitors path truncation handling

**Validates:**
- Deeply nested directory structures handled correctly
- Path truncation detected and indicated
- `truncated_long_process_path_count` incremented
- No crashes with extremely long paths (70+ levels)
- Path length exceeds PATH_MAX threshold

---

### 6. verify_ebpf_module_loading
**Priority:** 3  
**Reference:** Line 75 in ebpf_loader_test.cpp  
**Global Counter:** `module_event_count`

**Purpose:** Validates kernel module loading event detection.

**Test Steps:**
1. Lists currently loaded kernel modules
2. Identifies available test modules (dummy, loop, floppy)
3. Loads test kernel module using `modprobe`
4. Verifies module is loaded with `lsmod`
5. Unloads module using `modprobe -r`
6. Monitors module loading/unloading events

**Validates:**
- Module loading operations captured
- Module unloading monitored
- `module_event_count` incremented correctly
- Module names captured in events

**Note:** Requires root privileges for actual module operations.

---

### 7. verify_ebpf_process_vm_operations
**Priority:** 3  
**Reference:** Lines 70-71 in ebpf_loader_test.cpp  
**Global Counters:** `process_readv_count`, `process_writev_count`

**Purpose:** Validates process VM read/write operation monitoring.

**Test Steps:**
1. Creates C program using `process_vm_readv` and `process_vm_writev`
2. Forks child process
3. Parent attempts to read child's memory with `process_vm_readv`
4. Parent attempts to write to child's memory with `process_vm_writev`
5. Also monitors memory access via `/proc` filesystem
6. Tests cross-process memory operations

**Validates:**
- `process_vm_readv` operations captured
- `process_vm_writev` operations captured
- Cross-process memory access monitored
- `process_readv_count` and `process_writev_count` increment

**Note:** May require `CAP_SYS_PTRACE` capability; syscalls invoked even if permissions fail.

---

## Test Format Consistency

All new tests maintain consistency with existing LISA tests:

### Decorator Pattern
```python
@TestCaseMetadata(
    description="""...""",
    priority=1,  # 1=high, 2=medium, 3=low
)
```

### Method Signature
```python
def verify_ebpf_<test_name>(self, node: Node, log: Logger) -> None:
```

### Structure
1. **Log test start** - `log.info("Testing ...")`
2. **Setup** - Create test environment, files, users
3. **Execute** - Run test operations
4. **Validate** - Assert expected outcomes
5. **Cleanup** - Remove test artifacts
6. **Log completion** - `log.info("Test completed")`

### Assertions
Uses `assertpy` library:
```python
assert_that(result.exit_code).is_equal_to(0)
assert_that(content).contains("expected text")
assert_that(value).is_true()
```

### Helper Function Usage
All tests leverage existing helper functions from `ebpf_helpers.py`:
- `create_test_program()` - Compiles C code on target node
- Automatic package installation for Azure Linux (CBLMariner)
- Gcc compilation with full toolchain (gcc, kernel-headers, glibc-devel, binutils)

## Mapping to C++ Reference Implementation

| LISA Test | C++ Counter/Function | Line(s) in ebpf_loader_test.cpp |
|-----------|---------------------|----------------------------------|
| verify_ebpf_user_authentication | userauth_success_count, userauth_failure_count | 45-46, 1104-1125, 1600-1620 |
| verify_ebpf_namespace_events | namespace_event_enriched_count | 49, 110-111 |
| verify_ebpf_tamper_protection | kill_tamper_count, expected_kill_tamper_count | 51-52, 1129-1160, 1500-1525 |
| verify_ebpf_stdout_extraction | stdout_path_extracted | 78, 1048-1052 |
| verify_ebpf_long_path_truncation | truncated_long_process_path_count | 72, 1045-1047, create_long_dentry_path() |
| verify_ebpf_module_loading | module_event_count | 75 |
| verify_ebpf_process_vm_operations | process_readv_count, process_writev_count | 70-71 |

## Complete Test Coverage

### Previously Existing (6 tests)
1. ✅ `verify_ebpf_btf_support` - BTF/vmlinux validation
2. ✅ `verify_ebpf_process_enrichment` - exec/fork event enrichment
3. ✅ `verify_ebpf_file_operations` - rename/access monitoring
4. ✅ `verify_ebpf_memory_operations` - mmap/mprotect syscalls
5. ✅ `verify_ebpf_syscall_monitoring` - prctl/dup/fcntl syscalls
6. ✅ `verify_ebpf_command_truncation` - 16KB command line handling

### Newly Added (7 tests)
7. ✅ `verify_ebpf_user_authentication` - PAM uprobe events
8. ✅ `verify_ebpf_namespace_events` - namespace operations
9. ✅ `verify_ebpf_tamper_protection` - tamper detection
10. ✅ `verify_ebpf_stdout_extraction` - stdout fd path extraction
11. ✅ `verify_ebpf_long_path_truncation` - long path handling
12. ✅ `verify_ebpf_module_loading` - module load/unload events
13. ✅ `verify_ebpf_process_vm_operations` - process VM read/write

**Total: 13 comprehensive eBPF validation tests**

## Running the New Tests

### Run all eBPF tests:
```bash
lisa \
  -r ./microsoft/runbook.yml \
  -v subscription_id:<your-subscription-id> \
  -v source_address_prefixes:"0.0.0.0/0"
```

### Run specific new test:
```bash
lisa \
  -r ./microsoft/runbook.yml \
  -v subscription_id:<your-subscription-id> \
  -v source_address_prefixes:"0.0.0.0/0" \
  -t EbpfLoaderSuite.verify_ebpf_user_authentication
```

### Run all new tests only:
```bash
lisa \
  -r ./microsoft/runbook.yml \
  -v subscription_id:<your-subscription-id> \
  -v source_address_prefixes:"0.0.0.0/0" \
  -t "EbpfLoaderSuite.verify_ebpf_user_authentication|EbpfLoaderSuite.verify_ebpf_namespace_events|EbpfLoaderSuite.verify_ebpf_tamper_protection|EbpfLoaderSuite.verify_ebpf_stdout_extraction|EbpfLoaderSuite.verify_ebpf_long_path_truncation|EbpfLoaderSuite.verify_ebpf_module_loading|EbpfLoaderSuite.verify_ebpf_process_vm_operations"
```

## Technical Notes

### Dependencies
All new tests use existing LISA infrastructure:
- **Tools:** Gcc, Ls, Cat, Echo, Make
- **OS Support:** Azure Linux (CBLMariner) 3.0+, Ubuntu 20.04+
- **Privileges:** Some tests require sudo (module loading, namespace creation, user management)

### Error Handling
- Proper try/finally blocks for cleanup
- Graceful degradation when features unavailable
- Clear logging of success and failure cases
- Fallback strategies (e.g., 50 levels if 75 fails for long paths)

### Performance Considerations
- Tests use timeouts to prevent hanging
- Background processes properly cleaned up
- Temporary files/users always removed
- Resource-intensive operations (deep directories) have limits

## Validation Status

✅ **Syntax Check:** No Python syntax errors  
✅ **Format Consistency:** Matches existing LISA test patterns  
✅ **Documentation:** All tests fully documented with docstrings  
✅ **Error Handling:** Proper cleanup and error handling implemented  
✅ **C++ Coverage:** All 7 remaining scenarios from ebpf_loader_test.cpp covered  

## Next Steps

1. **Test Execution:** Run the new tests on Azure Linux VMs to validate functionality
2. **Integration:** Verify tests work with existing eBPF infrastructure
3. **CI/CD:** Add new tests to continuous integration pipelines
4. **Documentation:** Update project documentation with new test descriptions
5. **Monitoring:** Track test success rates and identify any platform-specific issues
