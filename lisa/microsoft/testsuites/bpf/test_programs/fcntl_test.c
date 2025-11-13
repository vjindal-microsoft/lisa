/*
 * fcntl_test.c
 * Test program for fcntl system call operations
 *
 * This program tests various fcntl operations which should
 * be captured by eBPF monitoring.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void print_fd_flags(int flags) {
    printf("Flags: ");
    if (flags & O_RDONLY) printf("O_RDONLY ");
    if (flags & O_WRONLY) printf("O_WRONLY ");
    if (flags & O_RDWR) printf("O_RDWR ");
    if (flags & O_APPEND) printf("O_APPEND ");
    if (flags & O_NONBLOCK) printf("O_NONBLOCK ");
    printf("\n");
}

int main(int argc, char *argv[]) {
    int fd, result, flags;

    printf("=== fcntl Test Program ===\n");
    printf("PID: %d\n", getpid());

    // Open a test file
    fd = open("/tmp/fcntl_test_file.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("open failed");
        return 1;
    }
    printf("Opened file descriptor: %d\n", fd);

    // Test 1: F_GETFL - Get file status flags
    printf("\n--- Test 1: F_GETFL ---\n");
    flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        perror("fcntl F_GETFL failed");
        close(fd);
        return 1;
    }
    printf("Current file status flags:\n");
    print_fd_flags(flags);

    // Test 2: F_SETFL - Set file status flags (add O_APPEND)
    printf("\n--- Test 2: F_SETFL (add O_APPEND) ---\n");
    result = fcntl(fd, F_SETFL, flags | O_APPEND);
    if (result < 0) {
        perror("fcntl F_SETFL failed");
        close(fd);
        return 1;
    }
    printf("Added O_APPEND flag\n");

    // Verify the flag was set
    flags = fcntl(fd, F_GETFL);
    printf("Updated file status flags:\n");
    print_fd_flags(flags);

    // Test 3: F_GETFD - Get file descriptor flags
    printf("\n--- Test 3: F_GETFD ---\n");
    flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        perror("fcntl F_GETFD failed");
        close(fd);
        return 1;
    }
    printf("File descriptor flags: %d\n", flags);
    if (flags & FD_CLOEXEC) {
        printf("FD_CLOEXEC is set\n");
    } else {
        printf("FD_CLOEXEC is not set\n");
    }

    // Test 4: F_SETFD - Set close-on-exec flag
    printf("\n--- Test 4: F_SETFD (set FD_CLOEXEC) ---\n");
    result = fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (result < 0) {
        perror("fcntl F_SETFD failed");
        close(fd);
        return 1;
    }
    printf("Set FD_CLOEXEC flag\n");

    // Verify the flag was set
    flags = fcntl(fd, F_GETFD);
    if (flags & FD_CLOEXEC) {
        printf("FD_CLOEXEC verified\n");
    }

    // Test 5: F_DUPFD - Duplicate file descriptor
    printf("\n--- Test 5: F_DUPFD ---\n");
    int new_fd = fcntl(fd, F_DUPFD, 10);
    if (new_fd < 0) {
        perror("fcntl F_DUPFD failed");
        close(fd);
        return 1;
    }
    printf("Duplicated fd %d to %d\n", fd, new_fd);
    close(new_fd);

    // Clean up
    close(fd);
    unlink("/tmp/fcntl_test_file.txt");

    printf("\nSUCCESS: All fcntl operations completed\n");
    return 0;
}
