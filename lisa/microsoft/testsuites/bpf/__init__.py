# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
eBPF test suite package.

This package contains tests for validating eBPF loader functionality
including BTF support, process enrichment, file operations monitoring,
and system call interception.
"""

from .ebpf_loader import EbpfLoaderSuite

__all__ = ["EbpfLoaderSuite"]
