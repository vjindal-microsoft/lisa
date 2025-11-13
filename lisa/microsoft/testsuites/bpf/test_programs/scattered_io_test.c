/*
 * Scattered I/O test program for eBPF monitoring
 * Advanced tests for readv/writev with multiple vectors
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <errno.h>

#define TEST_FILE "/tmp/ebpf_scattered_io_test.dat"
#define NUM_VECTORS 10

int main(int argc, char *argv[]) {
    struct iovec iov_write[NUM_VECTORS];
    struct iovec iov_read[NUM_VECTORS];
    char write_buffers[NUM_VECTORS][128];
    char read_buffers[NUM_VECTORS][128];
    int fd;
    ssize_t bytes;
    int i;

    printf("=== Scattered I/O Test ===\n");
    printf("Testing readv/writev with %d vectors\n\n", NUM_VECTORS);

    // Initialize write buffers and vectors
    printf("Test 1: Preparing %d scatter-gather vectors...\n", NUM_VECTORS);
    for (i = 0; i < NUM_VECTORS; i++) {
        snprintf(write_buffers[i], sizeof(write_buffers[i]), 
                 "Vector %02d: Test data for scattered I/O\n", i);
        iov_write[i].iov_base = write_buffers[i];
        iov_write[i].iov_len = strlen(write_buffers[i]);
        printf("  Vector %d: %zu bytes\n", i, iov_write[i].iov_len);
    }

    // Test writev with multiple vectors
    printf("\nTest 2: writev() with %d vectors...\n", NUM_VECTORS);
    fd = open(TEST_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        perror("ERROR: open for writev");
        return 1;
    }

    bytes = writev(fd, iov_write, NUM_VECTORS);
    if (bytes < 0) {
        perror("ERROR: writev");
        close(fd);
        return 1;
    }
    printf("  ✓ writev() wrote %zd bytes in %d vectors to fd=%d\n", 
           bytes, NUM_VECTORS, fd);
    close(fd);

    // Test readv with multiple vectors
    printf("\nTest 3: readv() with %d vectors...\n", NUM_VECTORS);
    fd = open(TEST_FILE, O_RDONLY);
    if (fd < 0) {
        perror("ERROR: open for readv");
        return 1;
    }

    // Initialize read buffers and vectors
    for (i = 0; i < NUM_VECTORS; i++) {
        memset(read_buffers[i], 0, sizeof(read_buffers[i]));
        iov_read[i].iov_base = read_buffers[i];
        iov_read[i].iov_len = sizeof(read_buffers[i]);
    }

    bytes = readv(fd, iov_read, NUM_VECTORS);
    if (bytes < 0) {
        perror("ERROR: readv");
        close(fd);
        return 1;
    }
    printf("  ✓ readv() read %zd bytes in %d vectors from fd=%d\n", 
           bytes, NUM_VECTORS, fd);
    close(fd);

    // Verify data
    printf("\nTest 4: Verifying scattered read data...\n");
    int mismatches = 0;
    for (i = 0; i < NUM_VECTORS; i++) {
        if (strcmp(write_buffers[i], read_buffers[i]) != 0) {
            printf("  ✗ Vector %d: Data mismatch!\n", i);
            mismatches++;
        }
    }
    if (mismatches == 0) {
        printf("  ✓ All %d vectors verified successfully\n", NUM_VECTORS);
    } else {
        printf("  ✗ %d vectors had data mismatches\n", mismatches);
    }

    // Test partial vector I/O
    printf("\nTest 5: Partial vector writev/readv...\n");
    fd = open(TEST_FILE, O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        // Write first 5 vectors only
        bytes = writev(fd, iov_write, 5);
        printf("  ✓ Partial writev() wrote %zd bytes (first 5 vectors)\n", bytes);
        close(fd);
    }

    fd = open(TEST_FILE, O_RDONLY);
    if (fd >= 0) {
        // Read into first 5 vectors only
        for (i = 0; i < 5; i++) {
            memset(read_buffers[i], 0, sizeof(read_buffers[i]));
        }
        bytes = readv(fd, iov_read, 5);
        printf("  ✓ Partial readv() read %zd bytes (first 5 vectors)\n", bytes);
        close(fd);
    }

    // Test large vector count
    printf("\nTest 6: Testing with maximum vectors...\n");
    #define MAX_VECTORS 1024
    struct iovec large_iov[MAX_VECTORS];
    char large_buffer[MAX_VECTORS];
    
    for (i = 0; i < MAX_VECTORS; i++) {
        large_buffer[i] = 'A' + (i % 26);
        large_iov[i].iov_base = &large_buffer[i];
        large_iov[i].iov_len = 1;
    }

    fd = open(TEST_FILE, O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        bytes = writev(fd, large_iov, MAX_VECTORS);
        if (bytes > 0) {
            printf("  ✓ writev() with %d vectors wrote %zd bytes\n", 
                   MAX_VECTORS, bytes);
        } else {
            printf("  ⚠ writev() with %d vectors failed (may exceed system limit)\n", 
                   MAX_VECTORS);
        }
        close(fd);
    }

    // Cleanup
    unlink(TEST_FILE);
    printf("  ✓ Cleaned up test file\n");

    printf("\n=== Scattered I/O Test Completed Successfully ===\n");
    printf("Summary: Tested writev/readv with multiple vectors and various sizes\n");

    return 0;
}
