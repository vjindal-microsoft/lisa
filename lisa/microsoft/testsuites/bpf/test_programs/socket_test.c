/*
 * Socket operations test program for eBPF monitoring
 * Tests socket creation, bind, setsockopt, getsockopt operations
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

int main(int argc, char *argv[]) {
    int tcp_sock, udp_sock, unix_sock;
    struct sockaddr_in inet_addr;
    struct sockaddr_un unix_addr;
    int optval = 1;
    socklen_t optlen = sizeof(optval);
    int ret;

    printf("=== Socket Operations Test ===\n");
    printf("Testing socket(), bind(), setsockopt(), getsockopt()\n\n");

    // Test 1: TCP Socket (AF_INET, SOCK_STREAM)
    printf("Test 1: Creating TCP socket...\n");
    tcp_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (tcp_sock < 0) {
        perror("ERROR: socket(AF_INET, SOCK_STREAM)");
        return 1;
    }
    printf("  ✓ Created TCP socket: fd=%d\n", tcp_sock);

    // Bind TCP socket
    memset(&inet_addr, 0, sizeof(inet_addr));
    inet_addr.sin_family = AF_INET;
    inet_addr.sin_port = htons(12345);
    inet_addr.sin_addr.s_addr = INADDR_ANY;

    ret = bind(tcp_sock, (struct sockaddr*)&inet_addr, sizeof(inet_addr));
    if (ret < 0) {
        perror("WARNING: bind TCP socket");
    } else {
        printf("  ✓ Bound TCP socket to 0.0.0.0:12345\n");
    }

    // Set socket option SO_REUSEADDR
    printf("\nTest 2: Setting socket option SO_REUSEADDR...\n");
    optval = 1;
    ret = setsockopt(tcp_sock, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));
    if (ret < 0) {
        perror("ERROR: setsockopt(SO_REUSEADDR)");
    } else {
        printf("  ✓ Set SO_REUSEADDR on TCP socket\n");
    }

    // Get socket option SO_REUSEADDR
    printf("\nTest 3: Getting socket option SO_REUSEADDR...\n");
    optval = 0;
    optlen = sizeof(optval);
    ret = getsockopt(tcp_sock, SOL_SOCKET, SO_REUSEADDR, &optval, &optlen);
    if (ret < 0) {
        perror("ERROR: getsockopt(SO_REUSEADDR)");
    } else {
        printf("  ✓ Got SO_REUSEADDR value: %d (expected: 1)\n", optval);
    }

    // Set another option: SO_KEEPALIVE
    printf("\nTest 4: Setting socket option SO_KEEPALIVE...\n");
    optval = 1;
    ret = setsockopt(tcp_sock, SOL_SOCKET, SO_KEEPALIVE, &optval, sizeof(optval));
    if (ret < 0) {
        perror("ERROR: setsockopt(SO_KEEPALIVE)");
    } else {
        printf("  ✓ Set SO_KEEPALIVE on TCP socket\n");
    }

    close(tcp_sock);
    printf("  ✓ Closed TCP socket\n");

    // Test 5: UDP Socket (AF_INET, SOCK_DGRAM)
    printf("\nTest 5: Creating UDP socket...\n");
    udp_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_sock < 0) {
        perror("ERROR: socket(AF_INET, SOCK_DGRAM)");
        return 1;
    }
    printf("  ✓ Created UDP socket: fd=%d\n", udp_sock);
    close(udp_sock);
    printf("  ✓ Closed UDP socket\n");

    // Test 6: Unix Domain Socket (AF_UNIX, SOCK_STREAM)
    printf("\nTest 6: Creating Unix domain socket...\n");
    unix_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (unix_sock < 0) {
        perror("ERROR: socket(AF_UNIX, SOCK_STREAM)");
        return 1;
    }
    printf("  ✓ Created Unix domain socket: fd=%d\n", unix_sock);

    // Bind Unix socket to path
    memset(&unix_addr, 0, sizeof(unix_addr));
    unix_addr.sun_family = AF_UNIX;
    snprintf(unix_addr.sun_path, sizeof(unix_addr.sun_path), 
             "/tmp/ebpf_test_socket_%d", getpid());

    ret = bind(unix_sock, (struct sockaddr*)&unix_addr, sizeof(unix_addr));
    if (ret < 0) {
        perror("WARNING: bind Unix socket");
    } else {
        printf("  ✓ Bound Unix socket to %s\n", unix_addr.sun_path);
        unlink(unix_addr.sun_path);  // Cleanup socket file
    }

    close(unix_sock);
    printf("  ✓ Closed Unix socket\n");

    printf("\n=== Socket Operations Test Completed Successfully ===\n");
    printf("Summary: Created 3 sockets (TCP, UDP, Unix), tested 3 socket options\n");

    return 0;
}
