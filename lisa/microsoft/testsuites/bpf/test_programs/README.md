# eBPF Test Programs

This directory contains standalone C test programs used for validating eBPF event capture in LISA tests.

## Overview

These programs are compiled and executed on Azure Linux VMs during eBPF test execution. Each program performs specific system calls that should be captured by the eBPF monitoring infrastructure.

## Test Programs

### Existing Test Programs (5)

1. **prctl_test.c** - Process control operations
   - Tests PR_SET_NAME, PR_GET_NAME operations
   - Validates prctl system call capture

2. **mmap_test.c** - Memory mapping operations
   - Tests mmap/munmap system calls
   - Validates memory mapping event capture

3. **process_vm_test.c** - Process VM operations
   - Tests process_vm_readv/writev
   - Validates inter-process memory operations

4. **dup_test.c** - File descriptor duplication
   - Tests dup/dup2/dup3 operations
   - Validates fd duplication tracking

5. **fcntl_test.c** - File control operations
   - Tests fcntl system calls
   - Validates file descriptor manipulation

### New Test Programs (Phase 4)

6. **socket_test.c** - Socket operations
   - Creates TCP, UDP, and Unix domain sockets
   - Tests bind, setsockopt, getsockopt operations
   - Expected events: 3+ socket operations

7. **io_test.c** - Basic I/O operations
   - Tests read/write system calls
   - Tests readv/writev (scatter-gather I/O)
   - Uses 4KB buffers and 3-vector operations
   - Expected events: 4+ I/O operations

8. **scattered_io_test.c** - Advanced scatter-gather I/O
   - Tests readv/writev with multiple vectors (10 vectors)
   - Tests partial vector operations (5 of 10)
   - Tests maximum vector limits (1024 vectors)
   - Validates data integrity across vector operations
   - Expected events: Multiple readv/writev operations

9. **pipe_dup_fd_test.c** - Pipe dup fd collation
   - Creates pipe and duplicates read end to fd 15
   - Tests data transfer through duplicated fd
   - Matches C++ reference test case (ebpf_loader_test.cpp)
   - Expected events: pipe_dup_fd15_count increment

## Compilation

### On Azure Linux VM (Target Environment)

```bash
cd test_programs
make all
```

This compiles all test programs with:
- Compiler: gcc
- Flags: -Wall -Wextra -O2 -pthread
- Output: 9 executable files

### Individual Programs

```bash
make socket_test     # Compile socket_test.c
make io_test         # Compile io_test.c
make scattered_io_test
make pipe_dup_fd_test
```

### Cleanup

```bash
make clean  # Remove all compiled executables
```

## Usage in LISA Tests

These programs are automatically compiled and executed by LISA test infrastructure:

```python
# In ebpf_loader.py tests:
fixture = EbpfTestFixture()
try:
    # Compile test program
    node.execute(f"gcc -o {program_name} {source_file}")
    
    # Execute program
    node.execute(f"./{program_name}")
    
    # Validate captured events
    fixture.validate_events(expected_count, actual_count, 
                           threshold=0.95)
finally:
    fixture.cleanup()
```

## Event Validation

All test programs are designed to generate specific system call events:

- **socket_test**: socket, bind, setsockopt, getsockopt
- **io_test**: read, write, readv, writev
- **scattered_io_test**: Multiple readv/writev with varying vector counts
- **pipe_dup_fd_test**: pipe, dup2 to fd 15, read/write through duplicated fd

Tests use 95% threshold validation (actual >= expected * 0.95) to account for system variability.

## Test Program Design Patterns

Each test program follows these conventions:

1. **Clear Test Sections**: Numbered test steps with descriptions
2. **Descriptive Output**: Detailed console output for debugging
3. **Error Handling**: Comprehensive error checking and reporting
4. **Cleanup**: Proper resource cleanup (close fds, remove temp files)
5. **Verification**: Data integrity checks where applicable
6. **Exit Codes**: Returns 0 on success, 1 on failure

## Temporary Files

Test programs may create temporary files:
- `/tmp/ebpf_io_test.dat` (io_test)
- `/tmp/ebpf_scattered_io_test.dat` (scattered_io_test)

Files are automatically cleaned up after test execution.

## Debugging

To manually execute a test program:

```bash
# On Azure Linux VM
cd /path/to/test_programs
make socket_test
./socket_test
```

Check output for:
- ✓ marks indicate successful operations
- ✗ marks indicate failures
- Detailed error messages on failure

## Integration with LISA

These programs integrate with the LISA eBPF testing framework:

1. **EbpfTestFixture**: Python fixture class handles setup/cleanup
2. **ebpf_loader.py**: 18 test methods execute these programs
3. **ebpf_helpers.py**: Validation functions check event capture

See parent directory for Python test implementation.

## Reference Implementation

All test programs match the patterns from the C++ reference implementation:
- Source: `ebpf_loader_test.cpp`
- Maintained for compatibility with upstream eBPF testing

## Contributing

When adding new test programs:

1. Follow existing naming convention: `<operation>_test.c`
2. Add to `PROGRAMS` list in Makefile
3. Include numbered test steps with descriptions
4. Add comprehensive error handling
5. Document expected events in this README
6. Add corresponding Python test in ebpf_loader.py
7. Sync files to both `lisa/microsoft/` and `microsoft/` locations

## File Synchronization

Test programs exist in two locations:
- `lisa/microsoft/testsuites/bpf/test_programs/` (Python package)
- `microsoft/testsuites/bpf/test_programs/` (source repository)

Always keep both locations synchronized when making changes.
