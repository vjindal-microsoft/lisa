/*
 * Namespace Test Program for eBPF Event Monitoring
 * 
 * This program creates and operates in Linux namespaces to test
 * namespace event monitoring capabilities in eBPF programs.
 * 
 * Operations performed:
 * - Creates new PID namespace using unshare()
 * - Forks child process in new namespace
 * - Demonstrates namespace isolation
 * - Tests namespace switching detection
 * 
 * Note: Requires CAP_SYS_ADMIN or root privileges
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <sched.h>
#include <unistd.h>
#include <sys/wait.h>

int main() {
    printf("Original namespace, PID: %d\n", getpid());

    // Create new PID namespace
    pid_t pid = fork();
    if (pid == 0) {
        // Child process - create new namespace
        if (unshare(CLONE_NEWPID) == 0) {
            printf("Created new PID namespace\n");
            
            // Fork again to get PID 1 in new namespace
            pid_t child = fork();
            if (child == 0) {
                printf("In new namespace, PID: %d\n", getpid());
                sleep(1);
                return 0;
            } else if (child > 0) {
                waitpid(child, NULL, 0);
            }
        } else {
            perror("unshare failed");
            return 1;
        }
        return 0;
    } else if (pid > 0) {
        // Parent process waits
        waitpid(pid, NULL, 0);
    } else {
        perror("fork failed");
        return 1;
    }

    printf("Namespace test completed\n");
    return 0;
}
