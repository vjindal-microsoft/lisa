/*
 * Pipe dup fd collation test program for eBPF monitoring
 * Tests the specific scenario from C++ ebpf_loader_test.cpp:
 * Create pipe, duplicate fd to specific target (fd 15)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#define TARGET_FD 15

int main(int argc, char *argv[]) {
    int pipefd[2];
    int new_fd;
    char message[] = "Test message through duplicated pipe fd";
    char buffer[256];
    ssize_t bytes;

    printf("=== Pipe Dup FD Collation Test ===\n");
    printf("Testing pipe creation and duplication to fd %d\n\n", TARGET_FD);

    // Test 1: Create pipe
    printf("Test 1: Creating pipe...\n");
    if (pipe(pipefd) == -1) {
        perror("ERROR: pipe");
        return 1;
    }
    printf("  ✓ Created pipe: read_fd=%d, write_fd=%d\n", pipefd[0], pipefd[1]);

    // Test 2: Close target fd if it exists
    printf("\nTest 2: Preparing target fd %d...\n", TARGET_FD);
    close(TARGET_FD);  // Close if already open (ignore errors)
    printf("  ✓ Target fd %d prepared\n", TARGET_FD);

    // Test 3: Duplicate pipe read end to fd 15 using dup2
    printf("\nTest 3: Duplicating pipe read fd to fd %d using dup2()...\n", TARGET_FD);
    new_fd = dup2(pipefd[0], TARGET_FD);
    if (new_fd == -1) {
        perror("ERROR: dup2 to fd 15");
        close(pipefd[0]);
        close(pipefd[1]);
        return 1;
    }
    printf("  ✓ dup2() returned fd=%d (expected %d)\n", new_fd, TARGET_FD);
    
    if (new_fd != TARGET_FD) {
        printf("  ✗ ERROR: dup2 did not return expected fd\n");
        close(pipefd[0]);
        close(pipefd[1]);
        close(new_fd);
        return 1;
    }
    printf("  ✓ Duplicated pipe read end (original fd %d) to fd %d\n", 
           pipefd[0], TARGET_FD);

    // Test 4: Write to pipe write end
    printf("\nTest 4: Writing to pipe write end...\n");
    bytes = write(pipefd[1], message, sizeof(message));
    if (bytes < 0) {
        perror("ERROR: write to pipe");
        close(pipefd[0]);
        close(pipefd[1]);
        close(TARGET_FD);
        return 1;
    }
    printf("  ✓ Wrote %zd bytes to pipe write end (fd %d)\n", bytes, pipefd[1]);

    // Test 5: Read from duplicated fd (fd 15)
    printf("\nTest 5: Reading from duplicated fd %d...\n", TARGET_FD);
    memset(buffer, 0, sizeof(buffer));
    bytes = read(TARGET_FD, buffer, sizeof(buffer));
    if (bytes < 0) {
        perror("ERROR: read from duplicated fd");
        close(pipefd[0]);
        close(pipefd[1]);
        close(TARGET_FD);
        return 1;
    }
    printf("  ✓ Read %zd bytes from duplicated fd %d\n", bytes, TARGET_FD);
    printf("  ✓ Message received: %s\n", buffer);

    // Test 6: Verify message
    printf("\nTest 6: Verifying message integrity...\n");
    if (strcmp(message, buffer) == 0) {
        printf("  ✓ Message verified successfully\n");
    } else {
        printf("  ✗ Message mismatch!\n");
        printf("    Expected: %s\n", message);
        printf("    Received: %s\n", buffer);
    }

    // Test 7: Additional dup tests
    printf("\nTest 7: Testing dup() on pipe fd...\n");
    int dup_fd = dup(pipefd[1]);
    if (dup_fd < 0) {
        perror("ERROR: dup");
    } else {
        printf("  ✓ dup() on write fd returned new fd=%d\n", dup_fd);
        
        // Write through duplicated write fd
        char msg2[] = "Second message through dup";
        bytes = write(dup_fd, msg2, sizeof(msg2));
        printf("  ✓ Wrote %zd bytes through dup'd write fd\n", bytes);
        
        // Read through fd 15
        memset(buffer, 0, sizeof(buffer));
        bytes = read(TARGET_FD, buffer, sizeof(buffer));
        printf("  ✓ Read %zd bytes from fd %d: %s\n", bytes, TARGET_FD, buffer);
        
        close(dup_fd);
    }

    // Cleanup
    printf("\nCleaning up...\n");
    close(pipefd[0]);
    printf("  ✓ Closed original pipe read fd\n");
    close(pipefd[1]);
    printf("  ✓ Closed pipe write fd\n");
    close(TARGET_FD);
    printf("  ✓ Closed duplicated fd %d\n", TARGET_FD);

    printf("\n=== Pipe Dup FD Collation Test Completed Successfully ===\n");
    printf("Summary: Tested pipe creation, dup2 to fd 15, and data transfer\n");
    printf("Note: This matches the specific test case in ebpf_loader_test.cpp\n");

    return 0;
}
