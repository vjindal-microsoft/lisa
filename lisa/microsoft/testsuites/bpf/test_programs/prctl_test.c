/*
 * prctl_test.c
 * Test program for prctl system call monitoring
 *
 * This program tests PR_SET_NAME and PR_GET_NAME operations
 * which should be captured by eBPF process monitoring.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#define TEST_PROCESS_NAME "TestProcess123"

int main(int argc, char *argv[]) {
    char current_name[16] = {0};
    int result;

    printf("=== prctl Test Program ===\n");
    printf("PID: %d\n", getpid());

    // Get current process name
    result = prctl(PR_GET_NAME, current_name, 0, 0, 0);
    if (result != 0) {
        perror("prctl PR_GET_NAME failed");
        return 1;
    }
    printf("Current process name: %s\n", current_name);

    // Set new process name
    printf("Setting process name to: %s\n", TEST_PROCESS_NAME);
    result = prctl(PR_SET_NAME, TEST_PROCESS_NAME, 0, 0, 0);
    if (result != 0) {
        perror("prctl PR_SET_NAME failed");
        return 1;
    }

    // Verify the name was changed
    memset(current_name, 0, sizeof(current_name));
    result = prctl(PR_GET_NAME, current_name, 0, 0, 0);
    if (result != 0) {
        perror("prctl PR_GET_NAME (verify) failed");
        return 1;
    }
    printf("New process name: %s\n", current_name);

    // Check if names match
    if (strcmp(current_name, TEST_PROCESS_NAME) == 0) {
        printf("SUCCESS: Process name changed correctly\n");
        return 0;
    } else {
        printf("FAILED: Process name mismatch\n");
        return 1;
    }
}
