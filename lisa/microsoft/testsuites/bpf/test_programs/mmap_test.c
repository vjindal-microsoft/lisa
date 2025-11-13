/*
 * mmap_test.c
 * Test program for memory mapping operations
 *
 * This program tests mmap and mprotect operations which should
 * be captured by eBPF memory monitoring.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE_SIZE 4096
#define TEST_SIZE (PAGE_SIZE * 4)

void print_protection_flags(int prot) {
    printf("Protection flags: ");
    if (prot & PROT_READ) printf("READ ");
    if (prot & PROT_WRITE) printf("WRITE ");
    if (prot & PROT_EXEC) printf("EXEC ");
    if (prot == PROT_NONE) printf("NONE");
    printf("\n");
}

int main(int argc, char *argv[]) {
    void *addr;
    int result;

    printf("=== mmap Test Program ===\n");
    printf("PID: %d\n", getpid());
    printf("Test size: %d bytes\n", TEST_SIZE);

    // Test 1: mmap with READ|WRITE
    printf("\n--- Test 1: mmap with READ|WRITE ---\n");
    addr = mmap(NULL, TEST_SIZE, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr == MAP_FAILED) {
        perror("mmap failed");
        return 1;
    }
    printf("mmap successful at address: %p\n", addr);
    print_protection_flags(PROT_READ | PROT_WRITE);

    // Write some data to verify writability
    memset(addr, 'A', TEST_SIZE);
    printf("Written test data to mapped memory\n");

    // Test 2: mprotect to READ only
    printf("\n--- Test 2: mprotect to READ only ---\n");
    result = mprotect(addr, TEST_SIZE, PROT_READ);
    if (result != 0) {
        perror("mprotect (READ) failed");
        munmap(addr, TEST_SIZE);
        return 1;
    }
    printf("mprotect to READ successful\n");
    print_protection_flags(PROT_READ);

    // Test 3: mprotect to READ|WRITE|EXEC
    printf("\n--- Test 3: mprotect to READ|WRITE|EXEC ---\n");
    result = mprotect(addr, TEST_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (result != 0) {
        perror("mprotect (READ|WRITE|EXEC) failed");
        munmap(addr, TEST_SIZE);
        return 1;
    }
    printf("mprotect to READ|WRITE|EXEC successful\n");
    print_protection_flags(PROT_READ | PROT_WRITE | PROT_EXEC);

    // Test 4: Another mmap allocation
    printf("\n--- Test 4: Second mmap allocation ---\n");
    void *addr2 = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr2 == MAP_FAILED) {
        perror("second mmap failed");
        munmap(addr, TEST_SIZE);
        return 1;
    }
    printf("Second mmap successful at address: %p\n", addr2);

    // Clean up
    printf("\n--- Cleanup ---\n");
    munmap(addr, TEST_SIZE);
    munmap(addr2, PAGE_SIZE);
    printf("All memory unmapped\n");

    printf("\nSUCCESS: All memory operations completed\n");
    return 0;
}
