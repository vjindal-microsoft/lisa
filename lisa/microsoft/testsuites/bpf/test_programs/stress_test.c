/*
 * Stress Test Program for eBPF Event Drop Counter Testing
 * 
 * This program generates a high volume of file operations to stress
 * test the eBPF event collection system and verify drop counter tracking.
 * 
 * Operations performed:
 * - Creates 1000 temporary files rapidly
 * - Writes data to each file
 * - Deletes files immediately after creation
 * - Reports progress every 100 files
 * 
 * This high event load can trigger buffer fills and event drops,
 * allowing validation of drop counter mechanisms.
 */

#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

#define NUM_FILES 1000
#define PROGRESS_INTERVAL 100

int main() {
    char filename[256];
    int i;
    int success_count = 0;
    
    printf("Starting stress test - creating %d files rapidly\n", NUM_FILES);
    
    for (i = 0; i < NUM_FILES; i++) {
        snprintf(filename, sizeof(filename), "/tmp/stress_test_%d.dat", i);
        
        // Create, write, and delete file
        int fd = open(filename, O_CREAT | O_WRONLY, 0644);
        if (fd >= 0) {
            write(fd, "data", 4);
            close(fd);
            unlink(filename);
            success_count++;
        } else {
            perror("open failed");
        }
        
        // Report progress
        if ((i + 1) % PROGRESS_INTERVAL == 0) {
            printf("Progress: %d/%d files\n", i + 1, NUM_FILES);
        }
    }
    
    printf("Stress test completed - generated %d file operations (%d successful)\n", 
           NUM_FILES, success_count);
    
    if (success_count != NUM_FILES) {
        printf("WARNING: Some operations failed (%d/%d)\n", 
               NUM_FILES - success_count, NUM_FILES);
        return 1;
    }
    
    return 0;
}
