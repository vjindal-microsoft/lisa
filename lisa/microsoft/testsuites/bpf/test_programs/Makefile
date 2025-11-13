# Makefile for eBPF test programs
# Compile test programs for eBPF loader validation

CC = gcc
CFLAGS = -Wall -Wextra -O2 -pthread
LDFLAGS = -pthread

# List of test programs
PROGRAMS = prctl_test mmap_test process_vm_test dup_test fcntl_test \
           socket_test io_test scattered_io_test pipe_dup_fd_test stress_test \
           namespace_test

all: $(PROGRAMS)

prctl_test: prctl_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

mmap_test: mmap_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

process_vm_test: process_vm_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

dup_test: dup_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

fcntl_test: fcntl_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

socket_test: socket_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

io_test: io_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

scattered_io_test: scattered_io_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

pipe_dup_fd_test: pipe_dup_fd_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

stress_test: stress_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

namespace_test: namespace_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(PROGRAMS) *.o

.PHONY: all clean
