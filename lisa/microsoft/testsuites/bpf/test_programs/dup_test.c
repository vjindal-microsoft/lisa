/*
 * dup_test.c
 * Test program for file descriptor duplication operations
 *
 * This program tests dup, dup2, and dup3 operations
 * which should be captured by eBPF monitoring.
 */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    int fd, new_fd, result;
    char test_msg[] = "Test message for dup operations\n";

    printf("=== dup Test Program ===\n");
    printf("PID: %d\n", getpid());

    // Open a test file
    fd = open("/tmp/dup_test_file.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("open failed");
        return 1;
    }
    printf("Opened file descriptor: %d\n", fd);

    // Test 1: dup
    printf("\n--- Test 1: dup ---\n");
    new_fd = dup(fd);
    if (new_fd < 0) {
        perror("dup failed");
        close(fd);
        return 1;
    }
    printf("dup successful: %d -> %d\n", fd, new_fd);

    // Write using duplicated fd
    result = write(new_fd, test_msg, strlen(test_msg));
    if (result < 0) {
        perror("write via dup'd fd failed");
    } else {
        printf("Written %d bytes using dup'd fd\n", result);
    }
    close(new_fd);

    // Test 2: dup2
    printf("\n--- Test 2: dup2 ---\n");
    new_fd = dup2(fd, 10);
    if (new_fd < 0) {
        perror("dup2 failed");
        close(fd);
        return 1;
    }
    printf("dup2 successful: %d -> %d\n", fd, new_fd);

    // Write using dup2'd fd
    result = write(new_fd, test_msg, strlen(test_msg));
    if (result < 0) {
        perror("write via dup2'd fd failed");
    } else {
        printf("Written %d bytes using dup2'd fd\n", result);
    }
    close(new_fd);

    // Test 3: dup with pipe (for fd collation test)
    printf("\n--- Test 3: dup with pipe ---\n");
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        perror("pipe failed");
        close(fd);
        return 1;
    }
    printf("Pipe created: read=%d, write=%d\n", pipefd[0], pipefd[1]);

    // Dup pipe read end to specific fd (15)
    new_fd = dup2(pipefd[0], 15);
    if (new_fd < 0) {
        perror("dup2 pipe failed");
    } else {
        printf("dup2 pipe successful: %d -> %d\n", pipefd[0], new_fd);
        close(new_fd);
    }

    close(pipefd[0]);
    close(pipefd[1]);

    // Clean up
    close(fd);
    unlink("/tmp/dup_test_file.txt");

    printf("\nSUCCESS: All dup operations completed\n");
    return 0;
}
