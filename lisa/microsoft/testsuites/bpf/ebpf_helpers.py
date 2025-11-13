# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
Helper functions for eBPF loader tests.
This module provides utilities for:
- Loading and managing eBPF programs
- Parsing and validating eBPF events
- Creating and compiling test programs
- Event validation and verification
"""

from pathlib import Path
from typing import Any, Dict, List, Optional

from lisa import Logger, Node
from lisa.executable import Tool
from lisa.tools import Gcc, Make
from lisa.util import LisaException


class EbpfEvent:
    """Represents a parsed eBPF event with common fields."""

    def __init__(self, event_data: Dict[str, Any]) -> None:
        self.event_type = event_data.get("event_type", "")
        self.syscall_id = event_data.get("syscall_id", 0)
        self.pid = event_data.get("pid", 0)
        self.enriched = event_data.get("enriched", False)
        self.timestamp = event_data.get("timestamp", 0)
        self.return_code = event_data.get("return_code", 0)
        self.raw_data = event_data

    def __repr__(self) -> str:
        return (
            f"EbpfEvent(type={self.event_type}, syscall={self.syscall_id}, "
            f"pid={self.pid}, enriched={self.enriched})"
        )


class ProcessEvent(EbpfEvent):
    """Represents a process event (exec/fork) with enrichment data."""

    def __init__(self, event_data: Dict[str, Any]) -> None:
        super().__init__(event_data)
        self.process_path = event_data.get("process_path", "")
        self.cmdline = event_data.get("cmdline", "")
        self.cwd = event_data.get("cwd", "")
        self.is_truncated = event_data.get("is_truncated", False)


class FileEvent(EbpfEvent):
    """Represents a file operation event."""

    def __init__(self, event_data: Dict[str, Any]) -> None:
        super().__init__(event_data)
        self.path1 = event_data.get("path1", "")
        self.path2 = event_data.get("path2", "")


def load_ebpf_program(
    node: Node, log: Logger, features: Optional[List[str]] = None
) -> str:
    """
    Load eBPF program with specified features.

    Args:
        node: The node to load the program on
        log: Logger instance
        features: List of features to enable (e.g., ['ENRICHMENT', 'BTF', 'UPROBE'])

    Returns:
        Output from the loader indicating success/failure

    Raises:
        LisaException: If loading fails
    """
    if features is None:
        features = []

    log.info(f"Loading eBPF program with features: {features}")

    # Construct feature flags
    feature_flags = " ".join(features)

    # Load the eBPF program
    # This assumes the ebpf_loader_test binary is available
    cmd = f"./ebpf_loader_test 0 {feature_flags}"
    result = node.execute(cmd, sudo=True, shell=True)

    if result.exit_code != 0:
        raise LisaException(
            f"Failed to load eBPF program: {result.stdout}\n{result.stderr}"
        )

    log.info("eBPF program loaded successfully")
    return result.stdout


def parse_ebpf_events(output: str, log: Logger) -> List[EbpfEvent]:
    """
    Parse eBPF event output into structured data.

    Args:
        output: Raw output from eBPF program
        log: Logger instance

    Returns:
        List of parsed EbpfEvent objects
    """
    events: List[EbpfEvent] = []

    # Parse output line by line
    for line in output.splitlines():
        if not line.strip():
            continue

        # Look for event markers
        if "exec process event" in line:
            event = _parse_process_event(line, "exec")
            if event:
                events.append(event)
        elif "fork process event" in line:
            event = _parse_process_event(line, "fork")
            if event:
                events.append(event)
        elif "file event" in line:
            event = _parse_file_event(line)
            if event:
                events.append(event)

    log.info(f"Parsed {len(events)} events from output")
    return events


def _parse_process_event(line: str, event_type: str) -> Optional[ProcessEvent]:
    """Parse a process event line into a ProcessEvent object."""
    event_data: Dict[str, Any] = {"event_type": event_type}

    # Extract common fields
    if "pid:" in line:
        try:
            pid_str = line.split("pid:")[1].split(",")[0].strip()
            event_data["pid"] = int(pid_str)
        except (IndexError, ValueError):
            pass

    if "enriched:" in line:
        try:
            enriched_str = line.split("enriched:")[1].split(",")[0].strip()
            event_data["enriched"] = enriched_str == "1"
        except (IndexError, ValueError):
            pass

    if "binary path:" in line:
        try:
            path_str = line.split("binary path:")[1].split(",")[0].strip()
            event_data["process_path"] = path_str
        except IndexError:
            pass

    if "cmdline:" in line:
        try:
            cmdline_str = line.split("cmdline:")[1].strip()
            event_data["cmdline"] = cmdline_str
        except IndexError:
            pass

    if "cwd:" in line:
        try:
            cwd_str = line.split("cwd:")[1].split(",")[0].strip()
            event_data["cwd"] = cwd_str
        except IndexError:
            pass

    return ProcessEvent(event_data)


def _parse_file_event(line: str) -> Optional[FileEvent]:
    """Parse a file event line into a FileEvent object."""
    event_data: Dict[str, Any] = {"event_type": "file"}

    # Extract common fields
    if "pid:" in line:
        try:
            pid_str = line.split("pid:")[1].split(",")[0].strip()
            event_data["pid"] = int(pid_str)
        except (IndexError, ValueError):
            pass

    if "path1:" in line:
        try:
            path1_str = line.split("path1:")[1].split(",")[0].strip()
            event_data["path1"] = path1_str
        except IndexError:
            pass

    if "path2:" in line:
        try:
            path2_str = line.split("path2:")[1].split(",")[0].strip()
            event_data["path2"] = path2_str
        except IndexError:
            pass

    return FileEvent(event_data)


def validate_process_event(
    event: ProcessEvent,
    expected_path: Optional[str] = None,
    expected_cmd: Optional[str] = None,
    expected_cwd: Optional[str] = None,
    require_enriched: bool = True,
) -> bool:
    """
    Validate a process event contains expected data.

    Args:
        event: The ProcessEvent to validate
        expected_path: Expected process path (substring match)
        expected_cmd: Expected command line (substring match)
        expected_cwd: Expected working directory (substring match)
        require_enriched: Whether enrichment is required

    Returns:
        True if validation passes, False otherwise
    """
    if require_enriched and not event.enriched:
        return False

    if expected_path and expected_path not in event.process_path:
        return False

    if expected_cmd and expected_cmd not in event.cmdline:
        return False

    if expected_cwd and expected_cwd not in event.cwd:
        return False

    return True


def create_test_program(
    node: Node, log: Logger, program_name: str, source_code: str
) -> Path:
    """
    Create and compile a test program on the node.

    Args:
        node: The node to create the program on
        log: Logger instance
        program_name: Name of the program to create (without extension)
        source_code: C source code content

    Returns:
        Path to the compiled executable

    Raises:
        LisaException: If compilation fails
    """
    # Create source file
    source_file = node.working_path / f"{program_name}.c"
    output_file = node.working_path / program_name

    log.info(f"Creating test program {program_name}")

    # Write source code to file
    node.execute(f"cat > {source_file} << 'EOF'\n{source_code}\nEOF", shell=True)

    # Ensure gcc and development tools are installed
    gcc = node.tools[Gcc]
    
    # Install kernel headers and development tools (distribution-agnostic)
    from lisa.operating_system import (
        CBLMariner, Debian, Oracle, Posix, Redhat, Suse, Ubuntu
    )
    posix_os = node.os
    
    # Determine packages based on distribution
    if isinstance(posix_os, (CBLMariner, Oracle, Redhat)):
        # RHEL-based distributions
        packages = ["kernel-headers", "glibc-devel", "binutils"]
    elif isinstance(posix_os, (Ubuntu, Debian)):
        # Debian-based distributions
        packages = ["linux-headers-generic", "libc6-dev", "binutils"]
    elif isinstance(posix_os, Suse):
        # SUSE-based distributions
        packages = ["kernel-default-devel", "glibc-devel", "binutils"]
    else:
        # Generic fallback - try RHEL package names
        log.warning(f"Unknown distribution {type(posix_os).__name__}, using RHEL package names")
        packages = ["kernel-headers", "glibc-devel", "binutils"]
    
    log.info(f"Installing compilation dependencies: {packages}")
    posix_os.install_packages(packages)
    
    # Compile
    gcc.compile(
        filename=str(source_file),
        output_name=str(output_file),
        arguments="-pthread",
    )

    log.info(f"Compiled test program: {output_file}")
    return output_file


def copy_test_program(node: Node, log: Logger, local_path: Path) -> Path:
    """
    Copy a pre-compiled test program to the node.

    Args:
        node: The node to copy to
        log: Logger instance
        local_path: Local path to the test program

    Returns:
        Path to the program on the node
    """
    remote_path = node.working_path / local_path.name
    log.info(f"Copying {local_path.name} to node")
    node.shell.copy(local_path, remote_path)
    node.execute(f"chmod +x {remote_path}", shell=True)
    return remote_path


def count_events_by_type(events: List[EbpfEvent], event_type: str) -> int:
    """Count events of a specific type."""
    return sum(1 for e in events if e.event_type == event_type)


def get_enriched_events(events: List[EbpfEvent]) -> List[EbpfEvent]:
    """Filter events to only those that are enriched."""
    return [e for e in events if e.enriched]


def check_btf_support(node: Node, log: Logger) -> bool:
    """
    Check if BTF (BPF Type Format) is supported on the system.

    Args:
        node: The node to check
        log: Logger instance

    Returns:
        True if BTF is supported, False otherwise
    """
    # Check for /sys/kernel/btf/vmlinux
    result = node.execute("test -f /sys/kernel/btf/vmlinux", sudo=True)
    btf_available = result.exit_code == 0

    if btf_available:
        log.info("BTF support detected: /sys/kernel/btf/vmlinux exists")
    else:
        log.info("BTF support not available")

    return btf_available


def wait_for_ebpf_events(
    node: Node, log: Logger, timeout: int = 5
) -> None:
    """
    Wait for eBPF events to be processed.

    Args:
        node: The node running eBPF
        log: Logger instance
        timeout: Maximum seconds to wait
    """
    import time

    log.info(f"Waiting {timeout}s for eBPF events to be processed")
    time.sleep(timeout)


def validate_event_threshold(
    log: Logger,
    event_name: str,
    actual: int,
    expected: int,
    threshold: float = 0.95
) -> bool:
    """
    Validate event count meets threshold (matches C++ test_threshold logic).
    
    Args:
        log: Logger instance
        event_name: Name of event type being validated
        actual: Actual event count captured
        expected: Expected event count
        threshold: Minimum ratio of actual/expected (default 0.95 = 95%)
    
    Returns:
        True if validation passes, False otherwise
    """
    if expected == 0:
        log.debug(f"{event_name}: No events expected, skipping validation")
        return True
    
    ratio = actual / expected
    passed = ratio >= threshold
    
    log_msg = (
        f"{event_name} validation: "
        f"actual={actual}, expected={expected}, ratio={ratio:.2%}, "
        f"threshold={threshold:.0%} - {'PASS' if passed else 'FAIL'}"
    )
    
    if passed:
        log.info(log_msg)
    else:
        log.error(log_msg)
    
    return passed


def get_prctl_operation_name(operation: int) -> str:
    """Get human-readable name for prctl operation code"""
    operations = {
        1: "PR_SET_PDEATHSIG",
        2: "PR_GET_PDEATHSIG",
        3: "PR_GET_DUMPABLE",
        4: "PR_SET_DUMPABLE",
        8: "PR_GET_KEEPCAPS",
        9: "PR_SET_KEEPCAPS",
        15: "PR_SET_NAME",
        16: "PR_GET_NAME",
        19: "PR_SET_SECCOMP",
        21: "PR_GET_SECCOMP",
        22: "PR_CAPBSET_READ",
        23: "PR_CAPBSET_DROP",
        35: "PR_SET_MM",
        36: "PR_SET_CHILD_SUBREAPER",
        37: "PR_GET_CHILD_SUBREAPER",
    }
    return operations.get(operation, f"UNKNOWN({operation})")


def get_stdout_type_string(mode: int) -> str:
    """Get file type string from mode bits (S_IFMT)"""
    import stat
    
    if stat.S_ISREG(mode):
        return "regular file"
    elif stat.S_ISDIR(mode):
        return "directory"
    elif stat.S_ISCHR(mode):
        return "character device"
    elif stat.S_ISBLK(mode):
        return "block device"
    elif stat.S_ISFIFO(mode):
        return "FIFO/pipe"
    elif stat.S_ISLNK(mode):
        return "symbolic link"
    elif stat.S_ISSOCK(mode):
        return "socket"
    else:
        return f"unknown({mode})"


def parse_cmdline_args(cmdline: str) -> List[str]:
    """
    Parse null-separated command line arguments.
    Matches C++ split_cmdline function.
    """
    if not cmdline:
        return []
    
    # Split on null bytes
    args = cmdline.split('\x00')
    
    # Remove empty strings
    args = [arg for arg in args if arg]
    
    return args


def check_valid_path(path: str, min_components: int = 1) -> bool:
    """
    Validate path structure has minimum number of components.
    Matches C++ check_valid_path function.
    """
    if not path or path == "/":
        return min_components == 0
    
    # Remove leading/trailing slashes
    path = path.strip('/')
    
    # Split into components
    components = [c for c in path.split('/') if c]
    
    return len(components) >= min_components


class EbpfTestFixture:
    """
    Shared fixture for eBPF tests providing:
    - Automatic cleanup of test artifacts
    - Event validation with thresholds
    - Common test patterns
    """
    
    def __init__(self, node: Node, log: Logger, test_name: str):
        self.node = node
        self.log = log
        self.test_name = test_name
        
        # Cleanup tracking
        self.temp_files: List[Path] = []
        self.temp_dirs: List[Path] = []
        self.test_users: List[str] = []
        self.loaded_modules: List[str] = []
        self.background_pids: List[str] = []
        
        # Event tracking
        self.expected_events: dict = {}
        self.actual_events: dict = {}
        self.threshold: float = 0.95
        
        # Test directory
        self.test_dir = node.working_path / f"ebpf_test_{test_name}"
        node.execute(f"mkdir -p {self.test_dir}", shell=True)
        self.temp_dirs.append(self.test_dir)
    
    def register_temp_file(self, file_path: Path) -> None:
        """Register temporary file for cleanup"""
        self.temp_files.append(file_path)
    
    def register_temp_dir(self, dir_path: Path) -> None:
        """Register temporary directory for cleanup"""
        self.temp_dirs.append(dir_path)
    
    def register_test_user(self, username: str) -> None:
        """Register test user for cleanup"""
        self.test_users.append(username)
    
    def register_loaded_module(self, module_name: str) -> None:
        """Register loaded module for cleanup"""
        self.loaded_modules.append(module_name)
    
    def register_background_process(self, pid: str) -> None:
        """Register background process for cleanup"""
        self.background_pids.append(pid)
    
    def expect_events(self, event_type: str, count: int) -> None:
        """Set expected event count for validation"""
        self.expected_events[event_type] = count
    
    def record_event(self, event_type: str) -> None:
        """Record an actual event occurrence"""
        self.actual_events[event_type] = self.actual_events.get(event_type, 0) + 1
    
    def validate_events(self) -> None:
        """
        Validate actual event counts meet expected thresholds.
        Uses 95% threshold like C++ reference implementation.
        """
        for event_type, expected in self.expected_events.items():
            actual = self.actual_events.get(event_type, 0)
            
            if expected == 0:
                continue
            
            ratio = actual / expected if expected > 0 else 0
            passed = ratio >= self.threshold
            
            self.log.info(
                f"{event_type}: actual={actual}, expected={expected}, "
                f"ratio={ratio:.2%}, threshold={self.threshold:.0%}"
            )
            
            if not passed:
                raise AssertionError(
                    f"Event validation failed for {event_type}:\n"
                    f"  Expected: {expected}\n"
                    f"  Actual: {actual}\n"
                    f"  Ratio: {ratio:.2%}\n"
                    f"  Required threshold: {self.threshold:.0%}"
                )
    
    def compile_and_run_test_program(
        self,
        program_name: str,
        expected_output: Optional[str] = None,
        timeout: int = 30
    ) -> str:
        """
        Compile and execute a test program from test_programs directory.
        
        This method compiles a C program from the test_programs directory
        and executes it on the test node. The program is automatically
        registered for cleanup.
        
        Args:
            program_name: Name of the C program (without .c extension)
            expected_output: Optional string to verify in output
            timeout: Command timeout in seconds (default: 30)
            
        Returns:
            Program output as string
            
        Raises:
            LisaException: If compilation or execution fails
        """
        from pathlib import Path
        from lisa.operating_system import (
            CBLMariner, Debian, Oracle, Redhat, Suse, Ubuntu
        )
        from lisa.tools import Gcc
        
        # Get test programs directory (relative to this file)
        test_programs_dir = Path(__file__).parent / "test_programs"
        
        # Local source file path (Windows)
        local_source_file = test_programs_dir / f"{program_name}.c"
        
        if not local_source_file.exists():
            raise LisaException(
                f"Test program source file not found: {local_source_file}"
            )
        
        # Remote paths (Linux)
        remote_source_file = self.test_dir / f"{program_name}.c"
        binary_file = self.test_dir / program_name
        
        # Ensure gcc and development tools are installed
        gcc = self.node.tools[Gcc]
        posix_os = self.node.os
        
        # Determine packages based on distribution
        if isinstance(posix_os, (CBLMariner, Oracle, Redhat)):
            # RHEL-based distributions
            packages = ["kernel-headers", "glibc-devel", "binutils"]
        elif isinstance(posix_os, (Ubuntu, Debian)):
            # Debian-based distributions
            packages = ["linux-headers-generic", "libc6-dev", "binutils"]
        elif isinstance(posix_os, Suse):
            # SUSE-based distributions
            packages = ["kernel-default-devel", "glibc-devel", "binutils"]
        else:
            # Generic fallback - try RHEL package names
            self.log.warning(f"Unknown distribution {type(posix_os).__name__}, using RHEL package names")
            packages = ["kernel-headers", "glibc-devel", "binutils"]
        
        self.log.info(f"Installing compilation dependencies: {packages}")
        posix_os.install_packages(packages)
        
        self.log.info(f"Copying test program to remote node: {program_name}.c")
        
        # Copy source file to remote node
        self.node.shell.copy(
            local_path=local_source_file,
            node_path=remote_source_file
        )
        
        # Register source file for cleanup
        self.register_temp_file(remote_source_file)
        
        self.log.info(f"Compiling test program: {program_name}.c")
        
        # Use the Gcc tool to compile
        gcc.compile(
            filename=str(remote_source_file),
            output_name=str(binary_file),
            arguments="-Wall -Wextra -O2 -pthread",
        )
        
        # Register binary for cleanup
        self.register_temp_file(binary_file)
        
        self.log.info(f"Executing test program: {program_name}")
        
        # Execute the program
        result = self.node.execute(
            str(binary_file),
            shell=True,
            timeout=timeout
        )
        
        if result.exit_code != 0:
            raise LisaException(
                f"Test program {program_name} failed with exit code {result.exit_code}:\n"
                f"Stderr: {result.stderr}\n"
                f"Stdout: {result.stdout}"
            )
        
        # Verify expected output if provided
        if expected_output and expected_output not in result.stdout:
            raise LisaException(
                f"Expected output '{expected_output}' not found in {program_name} output.\n"
                f"Actual output:\n{result.stdout}"
            )
        
        self.log.info(f"Test program {program_name} completed successfully")
        return result.stdout
    
    def cleanup(self) -> None:
        """Clean up all test artifacts"""
        self.log.info(f"Cleaning up test artifacts for {self.test_name}")
        
        # Kill background processes
        for pid in self.background_pids:
            self.node.execute(f"kill -9 {pid} 2>/dev/null || true", shell=True, sudo=True)
        
        # Remove test users
        for user in self.test_users:
            self.log.debug(f"Removing test user: {user}")
            self.node.execute(f"userdel -r -f {user} 2>/dev/null || true", shell=True, sudo=True)
        
        # Unload kernel modules
        for module in self.loaded_modules:
            self.log.debug(f"Unloading module: {module}")
            self.node.execute(f"rmmod {module} 2>/dev/null || true", shell=True, sudo=True)
        
        # Remove temporary files
        for file_path in self.temp_files:
            self.node.execute(f"rm -f {file_path} 2>/dev/null || true", shell=True)
        
        # Remove temporary directories
        for dir_path in self.temp_dirs:
            self.node.execute(f"rm -rf {dir_path} 2>/dev/null || true", shell=True)
        
        self.log.info("Cleanup completed")
