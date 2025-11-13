/**
 * @file ebpf_loader_test.c
 * @brief Development tool to test ebpf_loader library
 * 
 * @copyright Copyright (c) 2021 Microsoft Corporation. All rights reserved.
 * 
 */
#include <array>
#include <atomic>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <stdexcept>
#include <thread>
#include <vector>
#include <cmath>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <linux/if_packet.h>
#include <linux/unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <errno.h>

#include "ebpf_plugin_loader.h"
#include "ebpf_arch_macros.h"
#include "event_defs.h"
using namespace std;
using namespace std::chrono;

atomic<long long> total_lost_count{ 0 };
atomic<long long> total_event_count{ 0 };
atomic<int> total_error_count{ 0 };
atomic<int> userauth_success_count {0};
atomic<int> userauth_failure_count {0};
atomic<int> exec_event_enriched_count {0};
atomic<int> fork_event_enriched_count {0};
atomic<int> namespace_event_enriched_count {0};
atomic<int> expected_test_truncated_cmd_count {0};
atomic<int> kill_tamper_count {0};
atomic<int> expected_kill_tamper_count {0};

const string expected_prctl_name = "TestProcess123";

u_int64_t btf_errors=0;
u_int64_t non_btf_errors=0;
bool is_btf_enabled = false;
struct GlobalCounters {
    int total_event_count;
    int proc_time_zero_count;
    int valid;
    int invalid_count;
    int fork_event_recieved;
    int truncated_cmdline_test_event_count; // global counter for specific test events with truncated command line
    int rename_event_received;
    int mmap_count; 
    int mprotect_count;
    int fcntl_count;
    int process_readv_count; // global counter for process_vm_readv events
    int process_writev_count; // global counter for process_vm_writev events
    int truncated_long_process_path_count; // global counter for truncated long process path events
    int prctl_count; // global counter for prctl events
    int prctl_set_name_count; // global counter for PR_SET_NAME prctl events
    int module_event_count; // global counter for module loading events
    int dup_event_count;
    int pipe_dup_fd15_count; // global counter for dup events specifically using fd 15
    int stdout_path_extracted; // global counter for stdout filename extraction events

    // Default constructor to initialize all members to 0
    GlobalCounters() : total_event_count(0),  proc_time_zero_count(0), valid(0), invalid_count(0), fork_event_recieved(0), rename_event_received(0),
            truncated_cmdline_test_event_count(0), mmap_count(0), mprotect_count(0), fcntl_count(0), process_readv_count(0), process_writev_count(0),truncated_long_process_path_count(0),
            prctl_count(0), prctl_set_name_count(0), module_event_count(0),dup_event_count(0), pipe_dup_fd15_count(0), stdout_path_extracted(0){}
};

struct ebpf_configuration_features 
{
    bool require_enrichment;
    bool require_uprobe;
    bool require_rbuff;
    bool require_feature_map;

    // Default constructor to initialize all members to false
    ebpf_configuration_features() : require_enrichment(false), require_uprobe(false), require_rbuff(false), require_feature_map(false) {}
};

GlobalCounters global_counters;
ebpf_configuration_features ebpf_features;
extern "C"
{
    typedef ebpf_info  (*ebpf_plugin_start_t)(
        const char *conf_folder,
        const int features,
        const uint64_t runtime_feature_flags,
        const struct syscall_config syscalls[],
        int syscalls_size,
        const int excluded_pids[],
        int excluded_pid_size,
        unsigned int max_ring_buffer_size,
        const uint32_t namespace_pids[],
        int namespace_pid_size,
        const struct tamper_protection_configurations tamper_protection_config,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_enable_syscall_events_t)(
        int,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_disable_syscall_events_t)(
        int,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_add_excluded_pid_t)(
        uint32_t pid,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_remove_excluded_pid_t)(
        uint32_t pid,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_add_namespace_uprobes_t)(
        uint32_t pid,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_remove_namespace_uprobes_t)(
        uint32_t pid,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_start_polling_t)(
        void *ctx,
        void (*event_cb)(void *ctx, int cpu, void *data, unsigned int size),
        void (*events_lost_cb)(void *ctx, int cpu, unsigned long long lost_cnt),
        void (*error_cb)(void* ctx, int error),
        char* error_buffer,
        int error_buffer_len,
        int perf_buffer_page_max,
        int perf_buffer_page_min);

    typedef int (*ebpf_plugin_get_events_dropped_buffer_count_t)(
        ebpf_prog_drop_counters* counters_out,
        char* error_buffer,
        int error_buffer_len);

    typedef int(*ebpf_plugin_add_tamper_excluded_pid_t)(
        uint32_t pid,
        char* error_buffer,
        int error_buffer_len);

    typedef int(*ebpf_plugin_remove_tamper_excluded_pid_t)(
        uint32_t pid,
        char* error_buffer,
        int error_buffer_len);

    typedef int (*ebpf_plugin_close_t)(void);
} 

namespace
{
    void list_process_fds(pid_t pid) {
    std::string fd_dir = "/proc/" + std::to_string(pid) + "/fd";
    
    cout << "=== File descriptors for PID " << pid << " ===" << endl;
    
    // Check if directory exists
    if (!std::filesystem::exists(fd_dir)) {
        cout << "Process " << pid << " no longer exists or fd directory not accessible" << endl;
        return;
    }
    
    try {
        for (const auto& entry : std::filesystem::directory_iterator(fd_dir)) {
            std::string fd_path = entry.path().string();
            std::string fd_name = entry.path().filename().string();
            
            // Read the symbolic link
            char link_target[PATH_MAX];
            ssize_t len = readlink(fd_path.c_str(), link_target, sizeof(link_target) - 1);
            
            if (len != -1) {
                link_target[len] = '\0';
                cout << "  fd " << fd_name << " -> " << link_target << endl;
            } else {
                cout << "  fd " << fd_name << " -> [error reading link]" << endl;
            }
        }
    } catch (const std::filesystem::filesystem_error& e) {
        cout << "Error accessing fd directory: " << e.what() << endl;
    }
    
    cout << "=== End of file descriptors ===" << endl;
}
    static constexpr auto test_threshold = 0.95;
    bool check_valid_path(const std::filesystem::path& path, unsigned int dentries_number)
    {   
        if ( path.empty()) 
        {
            return true; // Empty path or root is always valid
        }
        if (dentries_number >= KPATH_ENTRIES) {
            // check first character is not a slash
            return path.string().front() != '/'; 
        }
        else if (dentries_number == 0) {
           return false; // No dentries means no valid path
        }
        else 
        {
            return path.string().front() == '/';
        }
        return true;
    }
    std::string parse_kpath(const event_kpath_s& kpath)
    {
        std::string path = "";
        for (int i = kpath.dentries_number - 1; i >= 0; --i)
        {
            path += kpath.dentry[i];
            if (path.back() != '/' && i > 0 )
            {
                path += "/";
            }
        }
        // Remove trailing slash if it exists and path is not root
        if(path.back() == '/' && path != "/")
        {
            path.pop_back();
        }

        // For empty path or path containing only spaces return null 
        if (path.empty() || path.find_first_not_of(' ') == std::string::npos )
        {
            return "";
        }

        std::filesystem::path fpath(path);
        std::filesystem::path normalized_path = fpath.lexically_normal().string();
        bool is_valid_path = check_valid_path(normalized_path , kpath.dentries_number);
        assert(is_valid_path && "Invalid path detected in parse_kpath");
        return normalized_path;
    
    }

    auto hex_format = [](auto value) { 
        std::ostringstream oss;
        oss << "0x" << std::hex << (unsigned long)value;
        return oss.str();
    };
    static const char* get_prctl_operation(int option)
    {
        switch(option) {
            case 3:  return "PR_GET_DUMPABLE";
            case 4:  return "PR_SET_DUMPABLE";
            case 15: return "PR_SET_NAME";
            case 16: return "PR_GET_NAME";
            case 22: return "PR_SET_SECCOMP";
            case 35: return "PR_SET_MM";
            case 0x59616d61: return "PR_SET_PTRACER";
            default: return "UNKNOWN";
        }
    }
    
    static const char* get_stdout_type_string(unsigned short mode)
    {
        switch(mode) {
            case 0x8000:  // S_IFREG
                return "Regular File";
            case 0x4000:  // S_IFDIR
                return "Directory";
            case 0x2000:  // S_IFCHR
                return "Character Device (Terminal/TTY)";
            case 0x6000:  // S_IFBLK
                return "Block Device";
            case 0x1000:  // S_IFIFO
                return "FIFO/Pipe";
            case 0xA000:  // S_IFLNK
                return "Symbolic Link";
            case 0xC000:  // S_IFSOCK (NODE_TYPE_S_IFSOCK)
                return "Socket";
            case 0:
                return "Unknown (failed to read)";
            default:
                return "Unknown Type";
        }
    }

    static const char* get_tp_object_type_string(tamper_protection_object_type_s type)
    {
        switch(type) {
            case tamper_object_none:
                return "none";
            case tamper_object_file:
                return "file";
            case tamper_object_dir:
                return "directory";
            case tamper_object_symlink:
                return "symlink";
            case tamper_object_socket:
                return "socket";
            default:
                return "unknown";
        }
    }
    
    static const char* get_prot_flags(int prot)
    {
        static char buf[100];
        buf[0] = '\0';
        
        if (prot & 0x1)
            strcat(buf, "PROT_READ|");
        if (prot & 0x2)
            strcat(buf, "PROT_WRITE|");
        if (prot & 0x4)
            strcat(buf, "PROT_EXEC|");
        if (buf[0] == '\0')
            strcat(buf, "PROT_NONE");
        else
            buf[strlen(buf) - 1] = '\0'; // Remove trailing '|'
        
        return buf;
    }

    std::vector<std::string> split_cmdline(const char* cmdline, int argsize) 
    {
        std::vector<std::string> args;
        if (cmdline == nullptr || argsize <= 0) {
            return args;
        }
        
        // Convert the entire cmdline to a string
        std::string cmdline_str(cmdline, argsize);
        
        
        size_t start_pos = 0;
        while (start_pos < cmdline_str.size()) {
            // Find next null terminator
            auto null_pos = cmdline_str.find('\0', start_pos);
            
            // If no null terminator found, use the rest of the string
            if (null_pos == std::string::npos) {
                null_pos = cmdline_str.size();
            }
    
            // Calculate argument length
            size_t arg_len = null_pos - start_pos;
    
            if (arg_len > 0) {
                args.emplace_back(cmdline_str.substr(start_pos, arg_len));
            }
    
            // Move to next argument (skip the null terminator)
            start_pos = null_pos + 1;
            
            // Break if we've reached the end of the buffer or found a double null
            if (start_pos >= cmdline_str.size() || 
                (start_pos < cmdline_str.size() && cmdline_str[start_pos] == '\0')) {
                break;
            }
        }
        return args;
    }
    
    std::string parse_cmdline(const char* cmdline, int argsize, bool truncated) {
        std::string result;
    
        // Early return if cmdline is null or empty
        if (cmdline == nullptr || argsize <= 0) {
            return result;
        }
    
        // Split the cmdline into arguments
        std::vector<std::string> args = split_cmdline(cmdline, argsize);
    
        // Build the final string
        for (size_t i = 0; i < args.size(); i++) {
            result += args[i];
            
            // Add space between arguments, but not after the last one
            if (i < args.size() - 1) {
                result += " ";
            }
        }
    
        // Indicate if the command line was truncated
        if (truncated) {
            result += " [...]";
        }
    
        return result;
    }
    const auto ebpf_loader_lib_name = "libebpf_loader.so";
    
    void sanity_check( uint64_t start_time, unsigned int pid_ns_id)
    {
        if (!is_btf_enabled &&  start_time != 0 )
        {
            non_btf_errors++;
            cout << "eBPF: non-btf error: start_time is not zero. Check event details as below:" << endl;
        }
        if ( is_btf_enabled)
        {
            if (start_time <= 0 && pid_ns_id <= 0)
            {
                btf_errors++;
                cout << "eBPF: btf error: start_time or pid_ns_id is zero. Check event details as belwo:" << endl;   
            }
        }
    }
    long long get_process_start_time_ticks(pid_t pid) 
    {
        std::ifstream stat_file("/proc/" + std::to_string(pid) + "/stat");
        if (!stat_file.is_open()) {
            return 0 ;
        }

        
        std::string stat_content;
        std::getline(stat_file, stat_content);
        stat_file.close();

        
        std::istringstream iss(stat_content);
        std::vector<std::string> stat_fields;
        std::string field;
        while (iss >> field) {
            stat_fields.push_back(field);
        }

        // The start time is the 22nd field (index 21)
        if (stat_fields.size() < 22) {
            return 0 ;
        }
        
        return std::stoll(stat_fields[21]);
    }

    void check_start_time( std::string start_time, pid_t pid)
    {
        global_counters.total_event_count += 1;
        long long start_time_ticks = get_process_start_time_ticks(pid);

        if (start_time_ticks == 0)
        {
            global_counters.proc_time_zero_count += 1;
            return;
        }
        std::string start_time_str = std::to_string(start_time_ticks);
        if (start_time.find(start_time_str) == 0)
        {
            global_counters.valid += 1;
            return;
        }
        else
        {
            global_counters.invalid_count += 1;
        }
        return;
    }

    bool matches_command_pattern(const std::string& process_path, 
                           const std::string& process_cmdline,
                           const std::string& process_cwd,
                           const std::string& expected_path,
                           const std::string& expected_cmdline, 
                           bool is_cmd_truncated)
    {
        std::string cwd_pattern = "/eBPF";
        return process_path.find(expected_path) != std::string::npos &&
            process_cmdline.find(expected_cmdline) != std::string::npos &&
            process_cwd.find(cwd_pattern) != std::string::npos && 
            is_cmd_truncated;
    }
    bool check_long_process_path(const std::string& process_path, bool is_truncated )
    {
        std::string start_char = "56/57/58/59/6";
        std::string end_char = "simple_c_program";
        
        
        if (is_truncated && process_path.length() > start_char.length() + end_char.length()) {
            return process_path.substr(0, start_char.length()) == start_char &&
                   process_path.substr(process_path.length() - end_char.length()) == end_char;
        }
        return false;
    }
    bool contains_substring(const std::string& str, const std::string& substr)
    {
        return str.find(substr) != std::string::npos;
    }

    // Suppress alignment sanitizer warnings for this function
    // eBPF ring buffer provides 4-byte aligned data, but our event structures
    // contain unsigned long fields that would normally require 8-byte alignment
    __attribute__((no_sanitize("alignment")))
    void handle_bpf_events(void*, int, void* data, unsigned int size)
    {
        if (!data)
        {
            cout << "eBPF: null data arrived" << endl;
            return;
        }

        auto* event_start = static_cast<event_begin_s*>(data);

        if ((size <= sizeof(event_begin_s)) || // make sure we have enough data
            (event_start->code_bytes_start != CODE_BYTES) || // garbage check...
            (event_start->version != VERSION))     // version check...
        {
            cout << "eBPF: bad data has arrived in event begin struct - size: " << size << endl;
            return;
        }

        total_event_count++;

        // applying specialization logic for the noisier I/O syscalls
        switch(event_start->event_type)
        {
            case event_type_io:
            {
                event_io_s *event_io = static_cast<event_io_s*>(data);
                if ((size < sizeof(event_io_s)) || // make sure we have enough data
                    (event_io->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }
                sanity_check(event_io->base.start_time, event_io->base.pid_ns_id);

                if (event_io->base.a[0] == 0)
                {
                    #ifdef VERBOSITY
                    cout << "eBPF read event: syscall id: " << event_io->base.syscall_id <<
                            ", a0 = " << event_io->base.a[0] <<
                            ", a1 = " << event_io->base.a[1] <<
                            ", a2 = " << event_io->base.a[2] <<
                            ", a3 = " << event_io->base.a[3] <<
                            ", a4 = " << event_io->base.a[4] <<
                            ", a5 = " << event_io->base.a[5] <<
                            ", data_size: " << event_io->io_op.blob.data_size <<
                            ", data: " << event_io->io_op.blob.data <<
                            ", enriched: " << static_cast<int>(event_io->base.enriched) <<
                            ", pid: " << event_io->base.pid <<
                            ", start_time: " << event_io->base.start_time <<
                            ", pid2: " << event_io->base.pid2 <<
                            ", uid: " << event_io->base.uid <<
                            ", gid: " << event_io->base.gid <<
                            ", euid: " << event_io->base.euid <<
                            ", egid: " << event_io->base.egid <<
                            ", RC: " << event_io->base.return_code <<
                            ", pid_ns_id: " << event_io->base.pid_ns_id << endl;
                    #endif
                }
                break;
            }
            case event_type_socket:
            {
                event_socket_s *event_socket = static_cast<event_socket_s*>(data);
                if ((size < sizeof(event_socket_s)) || // make sure we have enough data
                    (event_socket->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }
                sanity_check(event_socket->base.start_time, event_socket->base.pid_ns_id);

                #ifdef VERBOSITY
                cout << "eBPF socket event: syscall id: " << event_socket->base.syscall_id <<
                    ", a0 = " << event_socket->base.a[0] <<
                    ", a1 = " << event_socket->base.a[1] <<
                    ", a2 = " << event_socket->base.a[2] <<
                    ", a3 = " << event_socket->base.a[3] <<
                    ", a4 = " << event_socket->base.a[4] <<
                    ", a5 = " << event_socket->base.a[5] <<
                    ", a6 = " << event_socket->base.a[6] <<
                    ", enriched: " << static_cast<int>(event_socket->base.enriched) <<
                    ", pid: " << event_socket->base.pid <<
                    ", start_time: " << event_socket->base.start_time <<
                    ", pid2: " << event_socket->base.pid2 <<
                    ", uid: " << event_socket->base.uid <<
                    ", gid: " << event_socket->base.gid <<
                    ", euid: " << event_socket->base.euid <<
                    ", egid: " << event_socket->base.egid <<
                    ", RC: " << event_socket->base.return_code <<
                    ", pid_ns_id: " << event_socket->base.pid_ns_id << endl;
                #endif
                break;
            }

            case event_type_socketopt:
            {
                event_socketopt_s *event_file = static_cast<event_socketopt_s*>(data);
                if ((size < sizeof(event_socketopt_s)) || // make sure we have enough data
                    (event_file->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }
                sanity_check(event_file->base.start_time, event_file->base.pid_ns_id);
                #ifdef VERBOSITY
                cout << "eBPF socketopt event: syscall id: " << event_file->base.syscall_id <<
                    ", a0 = " << event_file->base.a[0] <<
                    ", a1 = " << event_file->base.a[1] <<
                    ", a2 = " << event_file->base.a[2] <<
                    ", a3 = " << event_file->base.a[3] <<
                    ", a4 = " << event_file->base.a[4] <<
                    ", a5 = " << event_file->base.a[5] <<
                    ", option_name: " << event_file->socketopt_op.option_name <<
                    ", enriched: " << static_cast<int>(event_file->base.enriched) <<
                    ", pid: " << event_file->base.pid <<
                    ", start_time: " << event_file->base.start_time <<
                    ", pid2: " << event_file->base.pid2 <<
                    ", uid: " << event_file->base.uid <<
                    ", gid: " << event_file->base.gid <<
                    ", euid: " << event_file->base.euid <<
                    ", egid: " << event_file->base.egid <<
                    ", RC: " << event_file->base.return_code <<
                    ", pid_ns_id: " << event_file->base.pid_ns_id << endl;
                #endif
                break;    
            }

            //case event_type_ebpfprog:
                // TODO: handle event_ebpfprog_s
            case event_type_file:
            {
                event_file_s *event_file = static_cast<event_file_s*>(data);
                if ((size < sizeof(event_file_s)) || // make sure we have enough data
                    (event_file->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: file bad data has arrived - size: " << size << endl;
                    return;
                }
                sanity_check(event_file->base.start_time, event_file->base.pid_ns_id);
                auto syscall_id = event_file->base.syscall_id;

                if (syscall_id == __NR_rename || syscall_id == __NR_renameat || syscall_id == __NR_renameat2) {
                    string path1 = event_file->file_op.path1.pathname;
                    string path2 = event_file->file_op.path2.pathname;

                    if (path1.empty() || path2.empty()) {
                        // cout << "Path is empty \n";
                        return; // or handle empty paths appropriately
                    }
                    if (contains_substring(path1, "r_test") || contains_substring(path2, "r_test")) {
                        global_counters.rename_event_received++;
                    }
                }

                #ifdef VERBOSITY
                cout << "eBPF file event: syscall id: " << event_file->base.syscall_id <<
                    ", a0 = " << event_file->base.a[0] <<
                    ", a1 = " << event_file->base.a[1] <<
                    ", a2 = " << event_file->base.a[2] <<
                    ", a3 = " << event_file->base.a[3] <<
                    ", a4 = " << event_file->base.a[4] <<
                    ", a5 = " << event_file->base.a[5] <<
                    ", path1: " << event_file->file_op.path1.pathname <<
                    ", path2: " << event_file->file_op.path2.pathname <<
                    ", enriched: " << static_cast<int>(event_file->base.enriched) <<
                    ", pid: " << event_file->base.pid <<
                    ", start_time: " << event_file->base.start_time <<
                    ", uid: " << event_file->base.uid <<
                    ", gid: " << event_file->base.gid <<
                    ", euid: " << event_file->base.euid <<
                    ", egid: " << event_file->base.egid <<
                    ", pid2: " << event_file->base.pid2 <<
                    ", RC: " << event_file->base.return_code <<
                    ", pid_ns_id: " << event_file->base.pid_ns_id << endl;
                #endif
                break;
            }
            case event_type_namespace:
            {
                event_namespace_s *event_namespace = static_cast<event_namespace_s *>(data);
                if ((size < sizeof(event_namespace_s)) || // make sure we have enough data
                    (event_namespace->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }
                sanity_check(event_namespace->base.start_time, event_namespace->base.pid_ns_id);

                namespace_event_enriched_count++;

                #ifdef VERBOSITY
                    cout << "eBPF namespace event: syscall id: " << event_namespace->base.syscall_id <<
                    ", a0 = " << event_namespace->base.a[0] <<
                    ", a1 = " << event_namespace->base.a[1] <<
                    ", a2 = " << event_namespace->base.a[2] <<
                    ", a3 = " << event_namespace->base.a[3] <<
                    ", a4 = " << event_namespace->base.a[4] <<
                    ", a5 = " << event_namespace->base.a[5] <<
                    ", enriched: " << static_cast<int>(event_namespace->base.enriched) <<
                    ", ns types: " << event_namespace->namespace_op.types <<
                    ", pid ns id: " << event_namespace->namespace_op.pid.id <<
                    ", mnt ns id: " << event_namespace->namespace_op.mnt.id <<
                    ", net ns id: " << event_namespace->namespace_op.net.id <<
                    ", uts ns id: " << event_namespace->namespace_op.uts.id <<
                    ", ipc ns id: " << event_namespace->namespace_op.ipc.id <<
                    ", cgroup ns id: " << event_namespace->namespace_op.cgroup.id <<
                    ", time ns id: " << event_namespace->namespace_op.time.id <<
                    ", user ns id: " << event_namespace->namespace_op.user.id <<
                    ", pid: " << event_namespace->base.pid <<
                    ", pid2: " << event_namespace->base.pid2 <<
                    ", RC: " << event_namespace->base.return_code <<
                    ", from pid_ns_id: " << event_namespace->base.pid_ns_id <<
                    ", from mnt_ns_id: " << event_namespace->mnt_ns_id << endl;
                #endif
                break;
            }
            case event_type_prctl:
            {
                event_prctl_s *event_prctl = static_cast<event_prctl_s*>(data);
                if ((size < sizeof(event_prctl_s)) || // make sure we have enough data
                    (event_prctl->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived in prctl event - size: " << size << endl;
                    return;
                }
                sanity_check(event_prctl->base.start_time, event_prctl->base.pid_ns_id);

                // Count prctl events
                global_counters.prctl_count += 1;
                
                // Count PR_SET_NAME events specifically and verify the name
                if (event_prctl->prctl_op.option == 15) { // PRCTL_MON_SET_NAME = 15
                    
                    // Check if this is the expected process name from our test
                    string received_name(event_prctl->prctl_op.process_name);
                    if (received_name == expected_prctl_name) {
                        global_counters.prctl_set_name_count += 1;
                    }
                }
                
                #ifdef VERBOSITY
                cout << "eBPF prctl event: syscall id: " << event_prctl->base.syscall_id <<
                    ", operation=" << get_prctl_operation(event_prctl->prctl_op.option)
                    << " (" << event_prctl->prctl_op.option << ")"
                    << ", process_name=\"" << event_prctl->prctl_op.process_name << "\""
                    << ", RC=" << event_prctl->base.return_code
                    << ", pid=" << event_prctl->base.pid
                    << ", enriched=" << static_cast<int>(event_prctl->base.enriched)
                    << ", start_time=" << event_prctl->base.start_time
                    << ", pid2=" << event_prctl->base.pid2
                    << ", uid=" << event_prctl->base.uid
                    << ", gid=" << event_prctl->base.gid
                    << ", euid=" << event_prctl->base.euid
                    << ", egid=" << event_prctl->base.egid
                    << ", pid_ns_id=" << event_prctl->base.pid_ns_id << endl;
                #endif
                break;
            }
            case event_type_regular:
            {
                event_regular_s *event_reg = static_cast<event_regular_s*>(data);
                if ((size < sizeof(event_regular_s)) || // make sure we have enough data
                    (event_reg->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }

                if ((event_reg->base.start_time <= 0) && (event_reg->base.pid_ns_id <= 0))
                {
                    btf_errors++;
                }
                if ( event_reg->base.syscall_id == __NR_fork || event_reg->base.syscall_id == __NR_execve)
                {
                    long long start_time_ticks = get_process_start_time_ticks(event_reg->base.pid);
                
                    if (start_time_ticks == 0) 
                    {
                        global_counters.proc_time_zero_count += 1;
                    } 
                    else {
                        std::string start_time_str = std::to_string(start_time_ticks);
                        std::string event_start_time_str = std::to_string(event_reg->base.start_time);

                        if (event_reg->base.syscall_id == __NR_fork && event_start_time_str.find(start_time_str) == 0 && event_reg->base.timestamp_enter_ns == 0)
                        {
                            global_counters.valid += 1;
                        } 
                        else if (event_reg->base.syscall_id == __NR_execve && event_start_time_str.find(start_time_str) == 0 && event_reg->base.timestamp_enter_ns >= event_reg->base.start_time)
                        {
                            global_counters.valid += 1;
                        } 
                        else {
                            global_counters.invalid_count += 1;
                            #ifdef VERBOSITY
                            std::cout << "eBPF regular event validation failed: "
                                    << "syscall id: " << event_reg->base.syscall_id << ", "
                                    << "pid: " << event_reg->base.pid << ", "
                                    << "start_time: " << event_reg->base.start_time << ", "
                                    << "optime: " << event_reg->base.timestamp_enter_ns << ", "
                                    << "starttimeproc: " << start_time_ticks << std::endl;
                            #endif
                        }
                    }
                    global_counters.total_event_count  += 1; 
                }
               
                #ifdef VERBOSITY
                 cout << "eBPF regular event: syscall id: " << event_reg->base.syscall_id <<
                    ", a0 = " << event_reg->base.a[0] <<
                    ", a1 = " << event_reg->base.a[1] <<
                    ", a2 = " << event_reg->base.a[2] <<
                    ", a3 = " << event_reg->base.a[3] <<
                    ", a4 = " << event_reg->base.a[4] <<
                    ", a5 = " << event_reg->base.a[5] <<
                    ", enriched: " << static_cast<int>(event_reg->base.enriched) <<
                    ", pid: " << event_reg->base.pid <<
                    ", start_time: " << event_reg->base.start_time <<
                     ", operationtime: " << event_reg->base.timestamp_enter_ns << 
                    ", pid2: " << event_reg->base.pid2 <<
                    ", uid: " << event_reg->base.uid <<
                    ", gid: " << event_reg->base.gid <<
                    ", euid: " << event_reg->base.euid <<
                    ", egid: " << event_reg->base.egid <<
                    ", RC: " << event_reg->base.return_code <<
                    ", pid_ns_id: " << event_reg->base.pid_ns_id << endl;
                #endif

                
                if (event_reg->base.syscall_id == __NR_fork || event_reg->base.syscall_id == __NR_execve || event_reg->base.syscall_id == __NR_exit) {
			        assert(event_reg->base.pid != 0 && event_reg->base.pid2 != 0);
		        }

                if (event_reg->base.syscall_id == __NR_process_vm_readv || event_reg->base.syscall_id == __NR_process_vm_writev)
                {
    
                     const char* op_type = (event_reg->base.syscall_id == __NR_process_vm_readv) ? "READ" : "WRITE";
                     pid_t target_pid = (pid_t)event_reg->base.a[0];
                    void* remote_iov_ptr = (void*)event_reg->base.a[3];
                    unsigned long remote_iov_count = event_reg->base.a[4];
                    if( remote_iov_count == 5)
                    {
                        if (event_reg->base.syscall_id == __NR_process_vm_readv)
                        {
                            global_counters.process_readv_count++;
                        }
                        else
                        {
                            global_counters.process_writev_count++;
                        }
                    }
                    #ifdef VERBOSITY
                    cout << "[CROSS-PROCESS MEMORY OPERATION] Type: " << op_type << ", Source PID: " << event_reg->base.pid << ", Target PID: " << target_pid << ", Remote iovec address: " << hex_format(remote_iov_ptr) << ", Remote iovec count: " << remote_iov_count << endl;
                    #endif
                }
                #ifdef VERBOSITY
                if (event_reg->base.syscall_id == __NR_memfd_create) {
                    cout << "MEMFD_CREATE: pid=" << event_reg->base.pid << ", fd=" << event_reg->base.return_code << ", flags=" << event_reg->base.a[1] << endl;
                } 
                #ifdef __NR_memfd_secret
                if (event_reg->base.syscall_id == __NR_memfd_secret) {
                    cout << "MEMFD_SECRET: pid=" << event_reg->base.pid << ", fd=" << event_reg->base.return_code << ", flags=" << event_reg->base.a[0] << endl;
                }
                #endif // end of __NR_memfd_secret
                #endif // end of VERBOSITY
               
                if (event_reg->base.syscall_id == __NR_mmap || event_reg->base.syscall_id == __NR_mprotect || event_reg->base.syscall_id == __NR_pkey_mprotect) {
                    size_t length = (size_t)event_reg->base.a[1];
                    int prot = (int)event_reg->base.a[2];

                    if (event_reg->base.syscall_id == __NR_mmap) {
                        ++global_counters.mmap_count;
                        int flags = (int)event_reg->base.a[3];
                        #ifdef VERBOSITY
                        cout << ", mmap: allocated=" << hex_format((unsigned long)event_reg->base.return_code)
                                << ", size=" << length 
                                << ", prot=" << get_prot_flags(prot) 
                                << ", flags=" << hex_format(flags)
                                << ", pid=" << event_reg->base.pid << endl;
                        #endif
                    } else {
                        ++global_counters.mprotect_count;
                        void* addr = (void*)event_reg->base.a[0];
                        #ifdef VERBOSITY
                        cout << "mprotect/ pkey_mprotect: addr=" << hex_format((unsigned long)addr)
                                << ", size=" << length 
                                << ", new_prot=" << get_prot_flags(prot) 
                                << ", RC=" << event_reg->base.return_code 
                                << ", sy"
                                << ", pid=" << event_reg->base.pid << endl;
                        #endif
                    }
                }
               
                if (event_reg->base.syscall_id == __NR_fcntl) {
                    ++global_counters.fcntl_count;
                    #ifdef VERBOSITY
                    int oldfd = (int)event_reg->base.a[0];
                    int cmd = (int)event_reg->base.a[1];
                    int arg = (int)event_reg->base.a[2];
                    cout << "fcntl: oldfd=" << oldfd
                         << ", cmd=" << cmd 
                         << ", arg=" << arg
                         << ", RC=" << event_reg->base.return_code 
                         << ", pid=" << event_reg->base.pid << endl;
                    #endif
                }
                
                if (event_reg->base.syscall_id == __NR_init_module || event_reg->base.syscall_id == __NR_finit_module) {
                    global_counters.module_event_count += 1;
                    #ifdef VERBOSITY
                    cout <<  "Module operation: syscall id: " << event_reg->base.syscall_id <<
                        ", a0 = " << event_reg->base.a[0] <<
                        ", a1 = " << event_reg->base.a[1] <<
                        ", a2 = " << event_reg->base.a[2] <<
                        ", enriched: " << static_cast<int>(event_reg->base.enriched) <<
                        ", pid: " << event_reg->base.pid <<
                        ", start_time: " << event_reg->base.start_time <<
                        ", pid2: " << event_reg->base.pid2 <<
                        ", uid: " << event_reg->base.uid <<
                        ", gid: " << event_reg->base.gid <<
                        ", euid: " << event_reg->base.euid <<
                        ", egid: " << event_reg->base.egid <<
                        ", RC: " << event_reg->base.return_code <<
                        ", pid_ns_id: " << event_reg->base.pid_ns_id << endl;
                    #endif

                }
                if (event_reg->base.syscall_id == __NR_dup2 || 
                    event_reg->base.syscall_id == __NR_dup3 || 
                    event_reg->base.syscall_id == __NR_dup)
                {
                    int oldfd = (int)event_reg->base.a[0];
                    int newfd = (int)event_reg->base.a[1];
                    
                    // Track pipe dup collation test events (using fd 15)
                    if (oldfd == 15 && event_reg->base.a[6] == 1) {
                        global_counters.pipe_dup_fd15_count += 1;
                    }
                    if (event_reg->base.a[6] == 0)
                    {
                        global_counters.dup_event_count += 1;
                    }
                    
                    #ifdef VERBOSITY
                    cout << "eBPF dup event: syscall id : " << event_reg->base.syscall_id << "oldfd: " << oldfd << ", newfd: " << newfd << ", pid: " << event_reg->base.pid << endl;
                    #endif
                    // list_process_fds(event_reg->base.pid);
                }
                break;
            }
            case event_type_fork_process:
            {
                event_fork_process_s *event_process = static_cast<event_fork_process_s*>(data);
                if ((size < sizeof(event_regular_s)) || // make sure we have enough data
                    (event_process->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    // return;
                }
                check_start_time(std::to_string(event_process->base.start_time), event_process->base.pid);

                if ((event_process->base.start_time <= 0) && (event_process->base.pid_ns_id <= 0))
                {
                    btf_errors++;
                }

                std::string process_path = parse_kpath(event_process->kpath_binary);
                std::string process_cwd = parse_kpath(event_process->kpath_cwd);

                if( (!process_path.empty()) && (!process_cwd.empty()) )
                {
                    fork_event_enriched_count++;
                }
                global_counters.fork_event_recieved += 1;

                #ifdef VERBOSITY
                cout << "eBPF fork process event: syscall id: " << event_process->base.syscall_id <<
                    ", a0 = " << event_process->base.a[0] <<
                    ", a1 = " << event_process->base.a[1] <<
                    ", a2 = " << event_process->base.a[2] <<
                    ", a3 = " << event_process->base.a[3] <<
                    ", a4 = " << event_process->base.a[4] <<
                    ", a5 = " << event_process->base.a[5] <<
                    ", enriched: " << static_cast<int>(event_process->base.enriched) <<
                    ", pid: " << event_process->base.pid <<
                    ", start_time: " << event_process->base.start_time <<
                    ", pid2: " << event_process->base.pid2 <<
                    ", ppid: " << event_process->base.pid2 <<
                    ", uid: " << event_process->base.uid <<
                    ", gid: " << event_process->base.gid <<
                    ", euid: " << event_process->base.euid <<
                    ", egid: " << event_process->base.egid <<
                    ", RC: " << event_process->base.return_code <<
                    ", pid_ns_id: " << event_process->base.pid_ns_id << 
                    ", cwd: " << process_cwd <<
                    ", binary path: " << process_path <<
                    ", is process path truncated: " << event_process->kpath_binary.is_truncated <<
                    ", is cwd truncated: " << event_process->kpath_cwd.is_truncated  << endl;
                #endif
		        assert(event_process->base.pid != 0 && event_process->base.pid2 != 0);
                break;
            }
            case event_type_exec_process:
            {
                event_exec_process_s *event_process = static_cast<event_exec_process_s*>(data);
                if ((size < sizeof(event_regular_s)) || // make sure we have enough data
                    (event_process->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    // return;
                }
                
                check_start_time(std::to_string(event_process->base.start_time), event_process->base.pid);

                if ((event_process->base.start_time <= 0) && (event_process->base.pid_ns_id <= 0))
                {
                    btf_errors++;
                }

                std::string process_cmdline = parse_cmdline(event_process->cmdline, 
                    event_process->argsize, 
                    event_process->truncated_cmdline);
                std::string process_cwd = parse_kpath(event_process->kpath_cwd);
                std::string process_path = parse_kpath(event_process->kpath_binary);
                bool is_cmd_truncated = event_process->truncated_cmdline;

                if (matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/ls", "/bin/ls -la" , !is_cmd_truncated) ||
                    matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/cat", "cat /etc/hostname" , !is_cmd_truncated) ||
                    matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/bash", "bash -c uname -ar",!is_cmd_truncated)||
                    matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/bash", "bash ./test/../test/test_scripts/test_bash.sh",!is_cmd_truncated)||
                    matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/bash", "bash ./test/test_scripts/test_bash.sh",!is_cmd_truncated)||
                    matches_command_pattern(process_path, process_cmdline, process_cwd, "python3", "python3 ./test/../test/test_scripts/test_python.py",!is_cmd_truncated))
                {
                    exec_event_enriched_count++;
                }
                else if (matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/echo", "AAAAAAAAA", is_cmd_truncated))
                {
                    global_counters.truncated_cmdline_test_event_count += 1;
                }
                else if(check_long_process_path(process_path, event_process->kpath_binary.is_truncated))
                {
                    global_counters.truncated_long_process_path_count += 1;
                }
                std::string stdout_filename = std::string(event_process->stdout_filename);

                // Check for specific test case: /bin/ls with arguments "ls -larth" and stdout filename "output.txt"
                if (matches_command_pattern(process_path, process_cmdline, process_cwd, "/bin/ls", "ls -larth" , !is_cmd_truncated) &&
                    stdout_filename == "output.txt" && event_process->stdout_type == 0x8000)
                {
                    global_counters.stdout_path_extracted++;
                }

                // #ifdef VERBOSITY
                cout << "eBPF exec process event: syscall id: " << event_process->base.syscall_id <<
                    ", a0 = " << event_process->base.a[0] <<
                    ", a1 = " << event_process->base.a[1] <<
                    ", a2 = " << event_process->base.a[2] <<
                    ", a3 = " << event_process->base.a[3] <<
                    ", a4 = " << event_process->base.a[4] <<
                    ", a5 = " << event_process->base.a[5] <<
                    ", enriched: " << static_cast<int>(event_process->base.enriched) <<
                    ", pid: " << event_process->base.pid <<
                    ", start_time: " << event_process->base.start_time <<
                    ", operation_time: " << event_process->operation_time <<
                    ", pid2: " << event_process->base.pid2 <<
                    ", ppid: " << event_process->parent_pid <<
                    ", uid: " << event_process->base.uid <<
                    ", gid: " << event_process->base.gid <<
                    ", euid: " << event_process->base.euid <<
                    ", egid: " << event_process->base.egid <<
                    ", RC: " << event_process->base.return_code <<
                    ", pid_ns_id: " << event_process->base.pid_ns_id << 
                    ", cwd: " << process_cwd << 
                    ", binary path: " << process_path <<
                    ", argcount" << event_process->argcount <<
                    ", argsize" << event_process->argsize <<
                    ", is process path truncated: " << event_process->kpath_binary.is_truncated <<
                    ", is cwd truncated: " << event_process->kpath_cwd.is_truncated <<
                    ", stdout_type: " << get_stdout_type_string(event_process->stdout_type) <<
                     ", stdout filename: " << stdout_filename <<
                    ", cmdline: " << process_cmdline << endl;
                // #endif
		        assert(event_process->base.pid != 0 && event_process->base.pid2 != 0 && event_process->parent_pid != 0);
                // Assert that if stdout_type is regular file (0x8000), then stdout filename should not be empty
                if (event_process->stdout_type == 0x8000) { // S_IFREG - Regular file
                    assert(!stdout_filename.empty() && "stdout filename should not be empty when stdout_type is regular file");
                }
                break;
            }
            case event_type_userauth:
            {
                event_userauth_s *event_reg = static_cast<event_userauth_s*>(data);
                if ((size < sizeof(event_userauth_s)) || // make sure we have enough data
                    (event_reg->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }
                if (event_reg->userauth_op.ret == 0) {
                    userauth_success_count++;
                } else {
                    userauth_failure_count++;
                }

                if (event_reg->userauth_op.pid_ns_id <= 0)
                {
                    btf_errors++;
                }
                #ifdef VERBOSITY
                cout<<" eBPF user authentication event :"
                    <<" pid: " << event_reg->userauth_op.pid
                    <<" pid_ns_id: " << event_reg->userauth_op.pid_ns_id
                    <<" terminal: " << event_reg->userauth_op.terminal
                    <<" rhost: " << event_reg->userauth_op.rhost
                    <<" user: " << event_reg->userauth_op.user
                    <<" ruser: " << event_reg->userauth_op.ruser
                    <<" ret: " << event_reg->userauth_op.ret << endl;
                #endif
                break;
            }
            case event_type_tamper:
            {
                event_tamper_protection_s *event = static_cast<event_tamper_protection_s*>(data);
                if ((size < sizeof(event_tamper_protection_s)) || // make sure we have enough data
                    (event->end.code_bytes_end != CODE_BYTES)) // garbage check...
                {
                    cout << "eBPF: bad data has arrived - size: " << size << endl;
                    return;
                }

                std::string process_path = parse_kpath(event->kpath_process);
                std::string src_path = parse_kpath(event->file_source);
                std::string dest_path = parse_kpath(event->file_destination);

                #ifdef VERBOSITY
                cout<<"eBPF tamper protection event :"
                    <<" operation_time: " << event->operation_time
                    <<" pid: " << event->base.pid
                    <<" syscall_id: " << event->base.syscall_id
                    <<" process_path: " << process_path
                    <<" src_path: " << src_path
                    <<" dest_path: " << dest_path
                    <<" object_type: " << get_tp_object_type_string(event->object_type)
                    <<" operation_type: " << event->operation_type 
                    <<" is_excluded_event: " << event->is_excluded_event << endl;
                #endif
                if (event->operation_type == tamper_operation_process_kill)
                {
                    kill_tamper_count++;
                    #ifdef VERBOSITY
                    cout << "Kill tamper event: sender=" << event->base.pid
                         << " target=" << event->base.a[0]
                         << " signal=" << event->base.a[1]
                         << " RC=" << event->base.return_code << endl;
                    #endif
                }
                break;
            }
            default:
                cout << "Type: " << event_start->event_type << std::endl;
        }
    }

    void handle_lost_events(void*, int, long long unsigned int lost_count)
    {
        #ifdef VERBOSITY
        cout << "eBPF: handle lost events called" << lost_count << endl;
        #endif
        total_lost_count += lost_count;
    }

    void handle_error(void*, int error)
    {
        cout << "eBPF: polling error " << error << endl;
        ++total_error_count;
    }

    std::string parent_path(std::string path)
    {
        return path.substr(0, path.find_last_of('/'));
    }
}

bool argumentExists(int argc, char **argv, const char* arg) {
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], arg) == 0) {
            return true;
        }
    }
    return false;
}

int checkProcessEventValidity() {
    
    int total_events = global_counters.total_event_count;
    int zero_count = global_counters.proc_time_zero_count;
    int valid_count = global_counters.valid;

    if (total_events == 0) {
        cout << "No process events were processed" << endl;
        return -2;
    }
    
    int effective_event_count = total_events - zero_count;
    if (effective_event_count > 0) {
        // Perform floating-point division
        double valid_fraction = static_cast<double>(valid_count) / effective_event_count;
        cout << "effective_event_count :  " << effective_event_count << endl;
        cout << "valid count :  " << valid_count << endl;
        cout << "valid Process event ratio : " << valid_fraction << endl; 
        // Check if the fraction is less than 0.95
        if (valid_fraction < test_threshold) {
            cout << "Timestamp is not resonant with the record" << endl;
            return -2;
        }
    }

    // Return 0 or another appropriate value if the condition is not met
    return 0;
}

bool check_ebpf_file_loaded(const std::string& file_loaded )
{
    if (ebpf_features.require_enrichment)
    {
        if (file_loaded.find("_enriched") == std::string::npos)
        {
            cout << "eBPF: Enrichment feature is enabled but the configuration file loaded is not for enrichment" << endl;
            return false;
        }
    }
    if (ebpf_features.require_rbuff)
    {
        if (file_loaded.find("_rbuff") == std::string::npos)
        {
            cout << "eBPF: Ringbuff feature is enabled but the configuration file loaded is not for ringbuff" << endl;
            return false;
        }
    }
    if (ebpf_features.require_uprobe)
    {
        if (file_loaded.find("_nonuprobe") != std::string::npos)
        {
            cout << "eBPF: Uprobe feature is enabled but the configuration file loaded is not for uprobe" << endl;
            return false;
        }
    }
    if (ebpf_features.require_feature_map)
    {
        if (file_loaded.find("_fmap") == std::string::npos)
        {
            cout << "eBPF: Feature map is required but the configuration file loaded is not a feature map variant" << endl;
            return false;
        }
    }

    
    return true;
}

int executeCommand(const char* command)
{
    FILE* pipe = popen(command, "r");
    if (!pipe)
    {
        cout << "popen failed" << endl;
        return 1;  // failure
    }
    
    char buffer[128];
    while (!feof(pipe))
    {
        if (fgets(buffer, 128, pipe) != NULL)
        {
            cout << buffer;
        }
    }

    int status = pclose(pipe);
    if (status == -1) {
        cout << "pclose failed" << endl;
        return 1;  // failure
    }

    return 0;  // success
}



void test_exec_truncated_cmdlines() {

    // Test with very long argument -> 16KB string
    std::string long_cmd = "/bin/echo ";
    for(int i = 0; i < 16384; i++) {
        long_cmd += "A";
    }
    long_cmd += " arg2  > /dev/null 2>&1";
    executeCommand(long_cmd.c_str());
    expected_test_truncated_cmd_count += 1;
}

std::string create_long_dentry_path() {
    // Build a path with exactly 70 directory segments
    std::string long_dentry = "./test/test_scripts/bin/long_dentry";
    
    // Add segments from 1 to 70
    for (int i = 1; i <= 70; i++) {
        long_dentry += "/" + std::to_string(i);
    }
    
    return long_dentry;
}

int main(int argc, char* argv[])
{
    auto configuration_folder_grandparent = std::string{ argv[0] };
    while (configuration_folder_grandparent.back() == '/')
    {
        configuration_folder_grandparent.pop_back();
    }
    auto configuration_folder = parent_path(parent_path(configuration_folder_grandparent));

    auto ebpf_loader_lib = dlopen(ebpf_loader_lib_name, RTLD_LAZY);
    if (!ebpf_loader_lib)
    {
        cout << "Could not load eBPF library! " << dlerror() << endl;
        exit(1);
    }

    auto load_symbol = [&](auto symbol_string)
    {
        auto symbol = dlsym(ebpf_loader_lib, symbol_string); 
        if (!symbol)
        {
            cout << "Could not load " << symbol << ": " << dlerror() << endl;
            exit(1);
        }
        return symbol;
    };

    auto ebpf_plugin_start = (ebpf_plugin_start_t) load_symbol("ebpf_plugin_start");
    auto ebpf_plugin_start_polling = (ebpf_plugin_start_polling_t) load_symbol("ebpf_plugin_start_polling");
    auto ebpf_plugin_close = (ebpf_plugin_close_t) load_symbol("ebpf_plugin_close");
    auto ebpf_plugin_enable_syscall_events = (ebpf_plugin_enable_syscall_events_t) load_symbol("ebpf_plugin_enable_syscall_events");
    auto ebpf_plugin_disable_syscall_events = (ebpf_plugin_disable_syscall_events_t) load_symbol("ebpf_plugin_disable_syscall_events");
    auto ebpf_plugin_add_excluded_pid = (ebpf_plugin_add_excluded_pid_t) load_symbol("ebpf_plugin_add_excluded_pid");
    auto ebpf_plugin_remove_excluded_pid = (ebpf_plugin_remove_excluded_pid_t) load_symbol("ebpf_plugin_remove_excluded_pid");
    auto ebpf_plugin_add_namespace_uprobes = (ebpf_plugin_add_namespace_uprobes_t) load_symbol("ebpf_plugin_add_namespace_uprobes");
    auto ebpf_plugin_remove_namespace_uprobes = (ebpf_plugin_remove_namespace_uprobes_t) load_symbol("ebpf_plugin_remove_namespace_uprobes");
    auto ebpf_plugin_get_events_dropped_buffer_count = (ebpf_plugin_get_events_dropped_buffer_count_t) load_symbol("ebpf_plugin_get_events_dropped_buffer_count");
    auto ebpf_plugin_add_tamper_excluded_pid = (ebpf_plugin_add_tamper_excluded_pid_t) load_symbol("ebpf_plugin_add_tamper_excluded_pid");
    auto ebpf_plugin_remove_tamper_excluded_pid = (ebpf_plugin_remove_tamper_excluded_pid_t) load_symbol("ebpf_plugin_remove_tamper_excluded_pid");

#ifdef __aarch64__
    auto syscalls_list = std::ifstream("./syscalls_aarch64.txt");
#else
    auto syscalls_list = std::ifstream("./syscalls.txt");
#endif
    auto syscalls = std::vector<syscall_config_s>{};
    if (syscalls_list.is_open()) 
    {
        std::string s;
        auto delim = std::string{"="};
        while(getline(syscalls_list, s))
        {
            auto pos = s.find(delim);
            auto r = s.substr(0,pos);
            try
            {
                auto value = stoi(r);
                
                
                bool require_success = true;
                // Special handling for init_module and finit_module - set to false instead of true
                if (value == __NR_init_module || value == __NR_finit_module) {
                    require_success = false;
                    cout << "Setting syscall " << value << " (module loading) to require_success=false" << endl;
                }
                syscalls.push_back({value, require_success});
            }
            catch(const std::exception& e)
            {
                std::cerr << e.what() << '\n';
            }                
        }
        syscalls_list.close(); 
    }
    else
    {
        cout << "eBPF: syscalls.txt not found in the current directory. Exiting" << endl;
    }

    auto error_message = std::array<char, 65536>{};
    
    auto feature_flag = PERF_FEATURES_NONE;
    printf("%d\n", argc);

    if (argc > 2)
    {
        if (argumentExists(argc, argv, "ENRICHMENT_AT_SOURCE_ENABLED")) 
        {
            cout << "FEATURE_ENRICHMENT_AT_SOURCE feature enabled" << endl;
            feature_flag |= FEATURE_ENRICHMENT_AT_SOURCE | PERF_FEATURES_BTF | FEATURE_RINGBUFF | FEATURE_UPROBE_LIBPAM;
            if(argumentExists(argc, argv, "ENRICHMENT_REQUIRED"))
            {
                ebpf_features.require_enrichment = true;
            }
        }
        
        if (argumentExists(argc, argv, "BTF_ENABLED")) 
        {
            cout << "PERF_FEATURES_BTF and FEATURE_PID_NS_ID_QUERY feature enabled" << endl;
            feature_flag |= PERF_FEATURES_BTF | FEATURE_PID_NS_ID_QUERY;
        }

        if (argumentExists(argc, argv, "UPROBE_ENABLED"))
        {
            cout << "FEATURE_UPROBE_LIBPAM feature enabled" << endl;
            feature_flag |= FEATURE_UPROBE_LIBPAM;
            if(argumentExists(argc, argv, "UPROBE_REQUIRED"))
            {
                ebpf_features.require_uprobe = true;
            }
        }
        
        if (argumentExists(argc, argv, "RINGBUFF_ENABLED"))
        {
            cout << "FEATURE_RINGBUFF feature enabled" << endl;
            feature_flag |= FEATURE_RINGBUFF;
            if(argumentExists(argc, argv, "RINGBUFF_REQUIRED"))
            {
                ebpf_features.require_rbuff = true;
            }
        }

        if (argumentExists(argc, argv, "FENTRY_FEXIT_ENABLED"))
        {
            cout << "FEATURE_FENTRY_FEXIT feature enabled" << endl;
            feature_flag |= FEATURE_FENTRY_FEXIT;
        }

        if (argumentExists(argc, argv, "ENABLE_MAP_BASED_THROTTLER"))
        {
            cout << "ENABLE_MAP_BASED_THROTTLER feature enabled" << endl;
            feature_flag |= ENABLE_MAP_BASED_THROTTLER;
        }
        
        if(argumentExists(argc, argv, "ENABLE_ALTERNATIVE_ENRICHMENT_HOOKS"))
        {
            cout << "ENABLE_ALTERNATIVE_ENRICHMENT_HOOKS feature enabled" << endl;
            feature_flag |= ENABLE_ALTERNATIVE_ENRICHMENT_HOOKS;
        }
        
        if(argumentExists(argc, argv, "FEATURE_MAP_FLIGHTING_ENABLED"))
        {
            cout << "FEATURE_RUNTIME_MAP_FLIGHTING feature enabled" << endl;
            feature_flag |= FEATURE_RUNTIME_MAP_FLIGHTING;
            if(argumentExists(argc, argv, "ENRICHMENT_REQUIRED") && argumentExists(argc, argv, "ENRICHMENT_AT_SOURCE_ENABLED"))
            {
                ebpf_features.require_feature_map = true;
            }
        }

        if(argumentExists(argc, argv, "ENABLE_TAMPER_PROTECTION"))
        {
            cout << "ENABLE_TAMPER_PROTECTION feature enabled" << endl;
            feature_flag |= ENABLE_TAMPER_PROTECTION;
        }
    }

    executeCommand("./test/test_scripts/copy_script_in_nested_directory.sh");
    
    // Configure runtime feature flags for testing
    uint64_t runtime_feature_flags = 0;
    if (argumentExists(argc, argv, "RUNTIME_FEATURE_STDOUT_EXTRACTION"))
    {
        cout << "RUNTIME_FEATURE_STDOUT_EXTRACTION enabled via feature map" << endl;
        runtime_feature_flags |= FEATURE_STDOUT_EXTRACTION;
    }

    struct tamper_protection_configurations tamper_protection_config = {
        .tamper_protect_paths = NULL,
        .tamper_protect_paths_count = 0,
        .tamper_excluded_pids = NULL,
        .tamper_excluded_pids_count = 0
    };

    std::vector<std::string> tamper_paths = {};
    auto tamper_path_count = tamper_paths.size();

    std::vector<pid_t> tamper_excluded_pids = {};
    auto tamper_excluded_pid_count = tamper_excluded_pids.size();
    
    // Initialise memory for tamper protection paths
    tamper_protection_config.tamper_protect_paths = new char*[tamper_path_count];
    for(int i = 0; i < tamper_path_count; i++)
    {
        tamper_protection_config.tamper_protect_paths[i] = new char[PATH_MAX];
        strncpy(tamper_protection_config.tamper_protect_paths[i], tamper_paths[i].c_str(), PATH_MAX - 1);
        tamper_protection_config.tamper_protect_paths[i][tamper_paths[i].size()] = '\0';
    }
    tamper_protection_config.tamper_protect_paths_count = tamper_path_count;

    // Initialise memory for excluded pids
    tamper_protection_config.tamper_excluded_pids = new uint32_t[tamper_excluded_pid_count];
    for(int i = 0; i < tamper_excluded_pid_count; i++)
    {
        tamper_protection_config.tamper_excluded_pids[i] = tamper_excluded_pids[i];
    }
    tamper_protection_config.tamper_excluded_pids_count = tamper_excluded_pid_count;

    auto kernel_info = ebpf_plugin_start(
        configuration_folder.c_str(),
        feature_flag,
        runtime_feature_flags,
        syscalls.data(),
        syscalls.size(),
        nullptr,
        0,
        2048,
        nullptr,
        0,
        tamper_protection_config,
        error_message.data(),
        error_message.size());
    
    auto result = kernel_info.return_code; 
    std::string file_loaded(kernel_info.fileloaded);
    
    cout << "The file loaded in the system is : "  << file_loaded  << endl;
    cout << "The return code for the ebpf_plugin_start : "  << result  << endl;
    cout << "eBPF Plugin Start Error Messages(if any): " << error_message.data() << endl;
    auto tp_loaded = kernel_info.tamper_protection_loaded;

    // thread handle for the kill test (may be started below)
    std::thread kill_test;

    if (!check_ebpf_file_loaded(file_loaded))
    {
        cout << "Not all required features are enabled in the configuration file" << endl;
        return -2;
    }
    bool is_source_enriched = false;
    bool is_feature_map_loaded = false; 
    if (file_loaded.find("_enriched") != std::string::npos)
    {
        is_source_enriched = true;
    }

    if(file_loaded.find("_fmap") != std::string::npos)
    {
        is_feature_map_loaded = true;
    }

    if(feature_flag & ENABLE_TAMPER_PROTECTION)
    {
        if(!kernel_info.tamper_protection_loaded)
        {
            cout << "Tamper protection feature is enabled but the configuration file loaded is not for tamper protection" << endl;
            return -2;
        }
        else
        {
            cout << "Tamper protection feature is enabled and the configuration file loaded is for tamper protection" << endl;
        }
    }

    if (result >= error_lowest)
    {
        cout << "IO error while starting plugin: " << error_message.data() << endl;
        exit(1);
    }

    if (result == warning_nobtf)
    {
        cout << "WARNING: unable to load BTF eBPF programs, loaded non-BTF programs" << endl;
        btf_errors=0; //Do not count btf errors when running in non-BTF mode
    }
    auto start = high_resolution_clock::now();
    result = ebpf_plugin_start_polling(
        nullptr,
        handle_bpf_events,
        handle_lost_events,
        handle_error,
        error_message.data(),
        error_message.size(),
        4096,
        32);

    if (result != 0)
    {
        cout << "IO error while polling plugin: " << error_message.data() << endl;
        exit(1);
    }

    bool should_exit = false;
    int userauth_success_count_expected = 0;
    int userauth_failure_count_expected = 0;
    //Send userauth and failure events for test
    std::thread userauth_test;
    if (feature_flag & FEATURE_UPROBE_LIBPAM)
    {
        userauth_success_count_expected = 1;
        userauth_failure_count_expected = 2;
        userauth_test = std::thread ([]()
        {
            //Create User
            executeCommand("useradd tmp-user");
            executeCommand("echo tmp-user:Q1@minePass | chpasswd");
            for(int i = 0; i < 30; i++)
            {
                cout <<"Iteration = " << i << endl;
                std::this_thread::sleep_for(std::chrono::milliseconds{ 1 });
                //successful login
                executeCommand("sshpass -p Q1@minePass ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no tmp-user@127.0.0.1 -C \"echo Bye\"");
                std::this_thread::sleep_for(std::chrono::milliseconds{ 1 });
                //failed login password
                executeCommand("sshpass -p wrongpass ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no tmp-user@127.0.0.1 -C \"echo Bye\"");
                std::this_thread::sleep_for(std::chrono::milliseconds{ 1 });
                //Failed ssh unknown user
                executeCommand("sshpass -p test1234 ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no unkown@127.0.0.1 -C \"echo Bye\"");
                std::this_thread::sleep_for(std::chrono::milliseconds{ 1 });
            }
            executeCommand("userdel tmp-user -f ");
        });
    }
    if (file_loaded.find("_btf") != std::string::npos)
    {
        is_btf_enabled = true;
    }
    auto long_dentry_path = create_long_dentry_path() + "/simple_c_program";
    bool throttler_enabled = false;
    int rename_events_expected = 0;
    std::thread generate_rename_events([&]() {
        executeCommand("touch r_test1 > /dev/null 2>&1");
        while (!should_exit)
        {
            executeCommand("mv r_test1 r_test2 > /dev/null 2>&1");
            executeCommand("mv r_test2 r_test1 > /dev/null 2>&1");

            if(!throttler_enabled)
            {
                rename_events_expected += 2;
            }

            std::this_thread::sleep_for(std::chrono::milliseconds{ 200 });
        }
        executeCommand("rm r_test1 > /dev/null 2>&1");
        executeCommand("rm r_test2 > /dev/null 2>&1");
    });

    std::thread throttler_thread([&]()
    {
        while (!should_exit)
        {
            std::this_thread::sleep_for(std::chrono::seconds{ 5 });
            throttler_enabled = true;

            std::cout << "Disabling the rename tracepoints" << std::endl;
            std::cout << ebpf_plugin_disable_syscall_events(__NR_rename, error_message.data(), error_message.size()) << std::endl;
            std::cout << ebpf_plugin_disable_syscall_events(__NR_renameat, error_message.data(), error_message.size()) << std::endl;
            auto start = std::chrono::high_resolution_clock::now();
            std::cout << ebpf_plugin_disable_syscall_events(__NR_renameat2, error_message.data(), error_message.size()) << std::endl;
            auto delta = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::high_resolution_clock::now() - start);
            std::cout << "Disabling took " << delta.count() << std::endl;

            if (should_exit) break;

            std::this_thread::sleep_for(std::chrono::seconds{ 5 });

            std::cout << "Re-enabling the rename tracepoints" << std::endl;
            std::cout << ebpf_plugin_enable_syscall_events(__NR_rename, error_message.data(), error_message.size()) << std::endl;
            std::cout << ebpf_plugin_enable_syscall_events(__NR_renameat, error_message.data(), error_message.size()) << std::endl;
            std::cout << ebpf_plugin_enable_syscall_events(__NR_renameat2, error_message.data(), error_message.size()) << std::endl;
            throttler_enabled = false;
        }
    });

    int exec_event_enriched_expected = 0;
    int script_run_count = 0;
    std::thread generate_process_events([&]()
    {
        while (!should_exit)
        {
            for (int i = 1; i <= 50; i++)
            {
                system("ls -larth > /tmp/output.txt");
                executeCommand("/bin/ls -la > /dev/null 2>&1");
                executeCommand("bash -c uname -ar > /dev/null 2>&1");
                executeCommand("cat /etc/hostname > /dev/null 2>&1");
                executeCommand("bash ./test/../test/test_scripts/test_bash.sh");
                executeCommand("./test/test_scripts/test_bash.sh");
                executeCommand("./test/../test/test_scripts/test_python.py");
            }
            exec_event_enriched_expected += 270; // some events gets dropped due to sudden event burst
            std::this_thread::sleep_for(std::chrono::seconds{ 1 });
            test_exec_truncated_cmdlines();
            executeCommand("./test/test_scripts/bin/test_process_readv_scattered");
            executeCommand("./test/test_scripts/bin/test_writev_scattered");
            executeCommand("./test/test_scripts/bin/test_memfd_n_memfd_secret");
            executeCommand("./test/test_scripts/bin/test_mmap_exec");
            executeCommand("./test/test_scripts/bin/test_mprotect_exec");
            executeCommand("./test/test_scripts/bin/test_prctl");
            executeCommand("./test/test_scripts/bin/test_module_loading");
            executeCommand("./test/test_scripts/bin/test_dup2_socket_fd");
            executeCommand("./test/test_scripts/bin/test_fcntl");
            executeCommand("./test/test_scripts/bin/test_pipe_dup_collation");
            executeCommand(long_dentry_path.c_str());
            script_run_count +=1 ; 
        }
    });

    if (tp_loaded) 
    {
        cout << "Starting tamper protection test." << endl;
        expected_kill_tamper_count = 1;
        kill_test = std::thread([&]() 
        {
            pid_t pid = fork();
            if (pid == 0) 
            {
                // Child: sleep to stay alive until killed
                sleep(10);
                _exit(0);
            } 
            else if (pid > 0) 
            {
                // Parent: give child a moment
                std::this_thread::sleep_for(std::chrono::milliseconds{100});
                pid_t sender_pid = getpid();
                // Exclude victim (child) process before sending kill signal
                int rc_exclude_victim = ebpf_plugin_add_tamper_excluded_pid(pid, error_message.data(), error_message.size());
                if (rc_exclude_victim != 0)
                {
                    std::cout << "Failed to exclude victim PID " << pid
                              << " rc=" << rc_exclude_victim
                              << " err=" << error_message.data() << std::endl;
                }
                else
                {
                    std::cout << "Excluded victim PID " << pid << " prior to SIGTERM" << std::endl;
                }
                std::cout << sender_pid << " sending SIGTERM to (excluded) child PID " << pid << std::endl;
                int kill_rc = kill(pid, SIGTERM);
                if (kill_rc != 0)
                {
                    std::cout << "Kill test: kill() failed errno=" << errno << " (" << std::strerror(errno) << ")" << std::endl;
                }
                else
                {
                    std::cout << "Kill test: SIGTERM sent successfully" << std::endl;
                }

                // Reap child
                int status = 0;
                waitpid(pid, &status, 0);

                // Remove victim exclusion after kill signal test completes
                int rc_remove_victim = ebpf_plugin_remove_tamper_excluded_pid(pid, error_message.data(), error_message.size());
                if (rc_remove_victim != 0)
                {
                    std::cout << "Failed to remove victim exclusion PID " << pid
                              << " rc=" << rc_remove_victim
                              << " err=" << error_message.data() << std::endl;
                } 
                else 
                {
                    std::cout << "Removed victim PID " << pid << " from exclusion list" << std::endl;
                }
            }
        });
    }

    cout << "eBPF polling has started, ";
    if (argc > 1 && strcmp(argv[1],"0") != 0)
    {
        try
        {
            auto wait_time = stoi(string(argv[1]));
            cout << "test for " << wait_time << " second." << endl;
            sleep(wait_time);
        }
        catch (const std::invalid_argument& ia) {
            cerr << "Invalid argument: " << ia.what() << '\n';
        }
    }
    else
    {
        cout << "test until user press Enter." << endl;
        // waiting for user to terminate the app
        cin.get();
    }

    auto stop = high_resolution_clock::now();
    should_exit = true;

    if (userauth_test.joinable()) {
        userauth_test.join();
    }

    throttler_thread.join();
    generate_rename_events.join();
    generate_process_events.join();
    if (kill_test.joinable()) 
    {
        kill_test.join();
    }
    cout << "Stopping test execution, waiting for 20 sec for the events to be processed" << endl;
    sleep(20); // wait for the last events to be processed

    executeCommand("./ebpf_query_utility");
    ebpf_prog_drop_counters drop_counters{};
    int get_drop_status = ebpf_plugin_get_events_dropped_buffer_count(&drop_counters, error_message.data(), error_message.size());
    ebpf_plugin_close();

    executeCommand("rm -rf test/test_scripts/bin/long_dentry");

    cout << "========================================" << endl;
    cout <<"Total number of events obtained == " << total_event_count << endl;
    cout <<"Total number of fork/exec events obtained = " << global_counters.total_event_count << endl;

    if(get_drop_status < 0)
    {
        cout << "Unable to fetch buffer drop count, err = " << error_message.data() << endl;
        return -2;
    }
    else
    {
        uint64_t total_dropped = 0;
        for (int i = 0; i < drop_reason__count; ++i) total_dropped += drop_counters.drop_reasons[i];
        cout << "Drop counters by reason:" << endl;
        cout << "  send_fail: " << drop_counters.drop_reasons[drop_reason_send_fail] << endl;
        cout << "  syscall_inactive: " << drop_counters.drop_reasons[drop_reason_syscall_inactive] << endl;
        cout << "  args_map_lookup_fail: " << drop_counters.drop_reasons[drop_reason_args_map_lookup_fail] << endl;
        cout << "  event_storage_unavail: " << drop_counters.drop_reasons[drop_reason_event_storage_unavail] << endl;
        cout << "  exec_event_map_fail: " << drop_counters.drop_reasons[drop_reason_exec_event_map_fail] << endl;
        cout << "  userauth_event_map_fail: " << drop_counters.drop_reasons[drop_reason_userauth_event_map_fail] << endl;
        cout << "  return_code_filtered: " << drop_counters.drop_reasons[drop_reason_return_code_filtered] << endl;
        cout << "Total number of events dropped (sum) = " << total_dropped << endl;
    }

    checkProcessEventValidity();
    
    if(total_event_count == 0 )
    {
        cout << "Test failed No events received" << endl;
        return -2;
    }

    if ((argc > 2) && ((strcmp(argv[2],"BTF_ENABLED") == 0)) && btf_errors)
    {
        cout << "BTF fields lost in " << btf_errors << " events" << endl;
    }

    if( non_btf_errors > 0.01 * total_event_count)
    {
        cout << "Start time wrongly populated in non btf code for  " << non_btf_errors << " events" << endl;
        return -2; 
    }

    auto duration = duration_cast<seconds>(stop - start);

    cout << " Event rate = " << (double)total_event_count/(duration.count()) << "  Total time = " << duration.count() << endl;
    if (total_lost_count.load() > 0)
    {
        cout << "Warning, lost " << total_lost_count << "  events." << endl;
    }

    if (total_error_count.load() > 0)
    {
        cout << "Test failed, find " << total_error_count << " errors." << endl;
        return -2;
    }

    if (feature_flag & ENABLE_TAMPER_PROTECTION)
    {
        cout << "Kill tamper events received = " << kill_tamper_count.load() << " expected: " << expected_kill_tamper_count.load() << endl;
        if (kill_tamper_count.load() < expected_kill_tamper_count.load())
        {
            cout << "Less than expected kill tamper events" << endl;
            return -2;
        }
    }

    cout << "Rename events for test files, count: " << global_counters.rename_event_received << " expected: " << rename_events_expected << endl;
    if (global_counters.rename_event_received < test_threshold * rename_events_expected)
    {
        cout << "Less than expected rename events Actual: " << global_counters.rename_event_received << " expected: " << rename_events_expected << endl;
        return -2; 
    }

    cout << "Mmap  events received: " << global_counters.mmap_count << endl;
    cout << "mprotect  events received: " << global_counters.mprotect_count << endl;
    if (global_counters.mmap_count == 0 ||  global_counters.mmap_count < test_threshold * script_run_count && global_counters.mmap_count < script_run_count - 2 )
    {
        cout << "Less than expected mmap events Actual: " << global_counters.mmap_count << " expected: " << script_run_count << endl;
        return -2; 
    }
    if (global_counters.mprotect_count == 0 ||  global_counters.mprotect_count < test_threshold * script_run_count && global_counters.mprotect_count < script_run_count - 2 )
    {
        cout << "Less than expected mprotect events Actual: " << global_counters.mprotect_count << " expected: " << script_run_count << endl;
        return -2; 
    }
   
    if (global_counters.process_readv_count == 0 ||  global_counters.process_readv_count < test_threshold * script_run_count && global_counters.process_readv_count < script_run_count - 2)
    {
        cout << "Less than expected process_vm_readv events Actual: " << global_counters.process_readv_count << " expected: " << script_run_count << endl;
        return -2; 
    }
    if (global_counters.process_writev_count == 0 ||  global_counters.process_writev_count < test_threshold * script_run_count && global_counters.process_writev_count < script_run_count - 2)
    {
        cout << "Less than expected process_vm_writev events Actual: " << global_counters.process_writev_count << " expected: " << script_run_count << endl;
        return -2; 
    }

    // Each script run should generate 1 PR_SET_NAME event
    if ( global_counters.prctl_set_name_count == 0 ||  global_counters.prctl_set_name_count < test_threshold * script_run_count && global_counters.prctl_set_name_count < script_run_count - 1 )
    {
        cout << "Less than expected PR_SET_NAME events Actual: " << global_counters.prctl_set_name_count << " expected: " << script_run_count << endl;
        return -2; 
    }

    // Each script run  generate 2 module events
    if ( global_counters.module_event_count == 0 || global_counters.module_event_count < test_threshold * script_run_count * 2 && global_counters.module_event_count < script_run_count * 2 - 2 )
    {
        cout << "Less than expected module loading events Actual: " << global_counters.module_event_count << " expected: " << script_run_count* 2 << endl;
        return -2; 
    }


    if(is_source_enriched)
    {
        cout << "Exec events for generated process, count = " << exec_event_enriched_count << " , Expected count: " <<  exec_event_enriched_expected << endl;
        cout << "Fork events for generated process, count = " << fork_event_enriched_count << " , Expected count: " <<  global_counters.fork_event_recieved << endl;        
        cout << "Truncated command line test count = " << global_counters.truncated_cmdline_test_event_count << endl;
        cout << "Truncated long process path count = " << global_counters.truncated_long_process_path_count << endl;
        cout << "fcntl  events received: " << global_counters.fcntl_count << endl;
        if (fork_event_enriched_count < test_threshold * global_counters.fork_event_recieved)
        {
            cout << "Less than expected enriched fork process events Actual: " << fork_event_enriched_count << " expected " << global_counters.fork_event_recieved << endl;
            return -2; 
        }
        if (exec_event_enriched_count < test_threshold * exec_event_enriched_expected)
        {
            cout << "Less than expected enriched exec process events Actual: " << exec_event_enriched_count << " expected " << exec_event_enriched_expected << endl;
            return -2; 
        }
    
        if (global_counters.truncated_cmdline_test_event_count == 0 || global_counters.truncated_cmdline_test_event_count < std::floor(test_threshold * expected_test_truncated_cmd_count))
        {
            cout << "Truncated command line test count is not as expected: " << global_counters.truncated_cmdline_test_event_count << "expected: " << expected_test_truncated_cmd_count << endl;
            return -2;
        }
        if (global_counters.truncated_long_process_path_count == 0 || global_counters.truncated_long_process_path_count < std::floor(test_threshold * script_run_count))
        {
            cout << "Truncated long process path count is not as expected: " << global_counters.truncated_long_process_path_count << "expected: " << script_run_count << endl;
            return -2;
        }
        if ( global_counters.dup_event_count == 0 ||  global_counters.dup_event_count < test_threshold * script_run_count * 3  && global_counters.dup_event_count < script_run_count * 3 -3   )
        {
            cout << "Less than expected dup2  events Actual: " << global_counters.dup_event_count << " expected: " << script_run_count* 3 << endl;
            return -2; 
        }

        if ( global_counters.pipe_dup_fd15_count == 0 || global_counters.pipe_dup_fd15_count < test_threshold * script_run_count * 2  && global_counters.pipe_dup_fd15_count < script_run_count * 2 - 2 )
        {
            cout << "Less than expected pipe dup collation events (fd 15) Actual: " << global_counters.pipe_dup_fd15_count << " expected: " << script_run_count * 3 << endl;
            return -2; 
        }
        
        if ( global_counters.fcntl_count == 0 || global_counters.fcntl_count < test_threshold * script_run_count * 2 && global_counters.fcntl_count < script_run_count * 2 - 2 )
        {
            cout << "Less than expected fcntl events Actual: " << global_counters.fcntl_count << " expected: " << script_run_count * 2 << endl;
            return -2; 
        }
    }
    cout  << "Stdout path extraction events received: " << global_counters.stdout_path_extracted << endl;
    if (is_feature_map_loaded && (runtime_feature_flags & FEATURE_STDOUT_EXTRACTION))
    {
        if (global_counters.stdout_path_extracted == 0 || (global_counters.stdout_path_extracted < std::floor(test_threshold * script_run_count *50)))
        {
            cout << "Stdout path extraction event count is not as expected: " << global_counters.stdout_path_extracted << " expected: " << script_run_count *50 << endl;
            return -2;
        }
    }
    else
    {
        if (global_counters.stdout_path_extracted > 0)
        {
            cout << "Stdout path extraction events received when not expected: " << global_counters.stdout_path_extracted << endl;
            return -2;
        }
    }
    cout <<"User Auth Success Count = " << userauth_success_count << endl;
    cout <<"User Auth Failure Count = " << userauth_failure_count << endl;
    if (userauth_success_count < userauth_success_count_expected)
    {
        cout<<"Less than expected user auth success event Actual: "<<userauth_success_count<<" expected: "<<userauth_success_count_expected << endl;
        return -3;
    }
    if (userauth_failure_count < userauth_failure_count_expected)
    {
        cout<<"Less than expected user auth failure event Actual: "<<userauth_failure_count<<" expected: "<<userauth_failure_count_expected << endl;
        return 0;
    }
    
    cout <<"Namespaces received count = " << namespace_event_enriched_count << endl;
    cout << "Test success!" << endl;
    return 0;
    
}
