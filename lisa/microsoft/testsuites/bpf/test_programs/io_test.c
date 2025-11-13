/*
 * I/O operations test program for eBPF monitoring
 * Tests read(), write(), readv(), writev() operations
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <errno.h>

#define TEST_FILE "/tmp/ebpf_io_test.dat"
#define BUFFER_SIZE 4096

int main(int argc, char *argv[]) {
    char write_buffer[BUFFER_SIZE];
    char read_buffer[BUFFER_SIZE];
    int fd;
    ssize_t bytes;

    printf("=== I/O Operations Test ===\n");
    printf("Testing read(), write(), readv(), writev()\n\n");

    // Initialize write buffer
    memset(write_buffer, 'A', BUFFER_SIZE);
    snprintf(write_buffer, BUFFER_SIZE, "Test data for eBPF I/O monitoring - %d bytes", BUFFER_SIZE);

    // Test 1: write() - Create and write to file
    printf("Test 1: write() operation...\n");
    fd = open(TEST_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        perror("ERROR: open for write");
        return 1;
    }
    printf("  ✓ Opened file: %s (fd=%d)\n", TEST_FILE, fd);

    bytes = write(fd, write_buffer, strlen(write_buffer));
    if (bytes < 0) {
        perror("ERROR: write");
        close(fd);
        return 1;
    }
    printf("  ✓ write() wrote %zd bytes to fd=%d\n", bytes, fd);
    close(fd);

    // Test 2: read() - Read back the file
    printf("\nTest 2: read() operation...\n");
    fd = open(TEST_FILE, O_RDONLY);
    if (fd < 0) {
        perror("ERROR: open for read");
        return 1;
    }
    printf("  ✓ Opened file for reading (fd=%d)\n", fd);

    memset(read_buffer, 0, BUFFER_SIZE);
    bytes = read(fd, read_buffer, BUFFER_SIZE);
    if (bytes < 0) {
        perror("ERROR: read");
        close(fd);
        return 1;
    }
    printf("  ✓ read() read %zd bytes from fd=%d\n", bytes, fd);
    read_buffer[bytes] = '\0';
    printf("  ✓ Read content: %s\n", read_buffer);
    close(fd);

    // Test 3: writev() - Scatter-gather write
    printf("\nTest 3: writev() operation (scatter-gather write)...\n");
    fd = open(TEST_FILE, O_WRONLY | O_TRUNC);
    if (fd < 0) {
        perror("ERROR: open for writev");
        return 1;
    }

    char buf1[] = "First chunk of data, ";
    char buf2[] = "Second chunk of data, ";
    char buf3[] = "Third chunk of data\n";

    struct iovec iov[3];
    iov[0].iov_base = buf1;
    iov[0].iov_len = strlen(buf1);
    iov[1].iov_base = buf2;
    iov[1].iov_len = strlen(buf2);
    iov[2].iov_base = buf3;
    iov[2].iov_len = strlen(buf3);

    bytes = writev(fd, iov, 3);
    if (bytes < 0) {
        perror("ERROR: writev");
        close(fd);
        return 1;
    }
    printf("  ✓ writev() wrote %zd bytes in 3 chunks to fd=%d\n", bytes, fd);
    close(fd);

    // Test 4: readv() - Scatter-gather read
    printf("\nTest 4: readv() operation (scatter-gather read)...\n");
    fd = open(TEST_FILE, O_RDONLY);
    if (fd < 0) {
        perror("ERROR: open for readv");
        return 1;
    }

    char rbuf1[30], rbuf2[30], rbuf3[30];
    memset(rbuf1, 0, sizeof(rbuf1));
    memset(rbuf2, 0, sizeof(rbuf2));
    memset(rbuf3, 0, sizeof(rbuf3));

    iov[0].iov_base = rbuf1;
    iov[0].iov_len = sizeof(rbuf1);
    iov[1].iov_base = rbuf2;
    iov[1].iov_len = sizeof(rbuf2);
    iov[2].iov_base = rbuf3;
    iov[2].iov_len = sizeof(rbuf3);

    bytes = readv(fd, iov, 3);
    if (bytes < 0) {
        perror("ERROR: readv");
        close(fd);
        return 1;
    }
    printf("  ✓ readv() read %zd bytes in 3 chunks from fd=%d\n", bytes, fd);
    printf("  ✓ Chunk 1: %s\n", rbuf1);
    printf("  ✓ Chunk 2: %s\n", rbuf2);
    printf("  ✓ Chunk 3: %s\n", rbuf3);
    close(fd);

    // Test 5: Large buffer write/read
    printf("\nTest 5: Large buffer write/read (%d bytes)...\n", BUFFER_SIZE);
    fd = open(TEST_FILE, O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        memset(write_buffer, 'B', BUFFER_SIZE);
        write_buffer[BUFFER_SIZE-1] = '\0';
        bytes = write(fd, write_buffer, BUFFER_SIZE);
        printf("  ✓ Wrote large buffer: %zd bytes\n", bytes);
        close(fd);
    }

    fd = open(TEST_FILE, O_RDONLY);
    if (fd >= 0) {
        memset(read_buffer, 0, BUFFER_SIZE);
        bytes = read(fd, read_buffer, BUFFER_SIZE);
        printf("  ✓ Read large buffer: %zd bytes\n", bytes);
        close(fd);
    }

    // Cleanup
    unlink(TEST_FILE);
    printf("  ✓ Cleaned up test file\n");

    printf("\n=== I/O Operations Test Completed Successfully ===\n");
    printf("Summary: Tested write, read, writev, readv with various buffer sizes\n");

    return 0;
}
