// Kernel and WindowServer evidence for the Ledger's Unix socket peer.
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Security/Security.h>
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <unistd.h>

struct LedgerProcess {
    uint64_t started_sec;
    uint64_t started_usec;
    int32_t parent;
    uint32_t uid;
    int32_t gui;
    int32_t tty;
    char executable[PROC_PIDPATHINFO_MAXSIZE];
};

static bool process_info(pid_t pid, struct proc_bsdinfo *info) {
    return pid > 1
        && proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info, sizeof(*info)) == sizeof(*info)
        && info->pbi_pid == (uint32_t)pid
        && info->pbi_status != SSTOP && info->pbi_status != SZOMB
        && !(info->pbi_flags & (PROC_FLAG_INEXIT | PROC_FLAG_TRACED));
}

static bool terminal_fd(pid_t pid, int fd, dev_t device, char *path, size_t len) {
    struct vnode_fdinfowithpath file = {0};
    if (proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, &file, sizeof(file)) != sizeof(file)
        || !S_ISCHR(file.pvip.vip_vi.vi_stat.vst_mode)
        || file.pvip.vip_vi.vi_stat.vst_rdev != (uint32_t)device
        || strncmp(file.pvip.vip_path, "/dev/tty", 8) != 0) {
        return false;
    }
    size_t size = strnlen(file.pvip.vip_path, sizeof(file.pvip.vip_path));
    if (size >= len || size == sizeof(file.pvip.vip_path)) return false;
    memcpy(path, file.pvip.vip_path, size + 1);
    return true;
}

bool oshioki_ledger_terminal(pid_t pid, char *path, size_t len) {
    struct proc_bsdinfo info = {0};
    char output[MAXPATHLEN];
    return process_info(pid, &info)
        && info.pbi_pgid == info.e_tpgid
        && terminal_fd(pid, STDIN_FILENO, info.e_tdev, path, len)
        && terminal_fd(pid, STDOUT_FILENO, info.e_tdev, output, sizeof(output))
        && strcmp(path, output) == 0;
}

bool oshioki_ledger_process(pid_t pid, struct LedgerProcess *result) {
    struct proc_bsdshortinfo info = {0};
    struct kinfo_proc details = {0};
    size_t length = sizeof(details);
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (pid <= 1
        || proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)
        || info.pbsi_pid != (uint32_t)pid || info.pbsi_status == SSTOP || info.pbsi_status == SZOMB
        || (info.pbsi_flags & (PROC_FLAG_INEXIT | PROC_FLAG_TRACED))
        || sysctl(mib, 4, &details, &length, NULL, 0) != 0 || length != sizeof(details)
        || details.kp_proc.p_pid != pid || details.kp_eproc.e_ppid != (pid_t)info.pbsi_ppid
        || proc_pidpath(pid, result->executable, sizeof(result->executable)) <= 0) return false;
    result->started_sec = details.kp_proc.p_starttime.tv_sec;
    result->started_usec = details.kp_proc.p_starttime.tv_usec;
    result->parent = info.pbsi_ppid;
    result->uid = info.pbsi_uid;
    result->tty = details.kp_eproc.e_tdev;
    @autoreleasepool {
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        result->gui = app && !app.terminated && app.activationPolicy == NSApplicationActivationPolicyRegular;
    }
    return true;
}

bool oshioki_ledger_peer_version(int fd, pid_t peer, uint32_t *version) {
    audit_token_t token;
    socklen_t length = sizeof(token);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) != 0
        || length != sizeof(token) || token.val[5] != (uint32_t)peer) return false;
    *version = token.val[7];
    return true;
}

bool oshioki_ledger_console_active(void) {
    @autoreleasepool {
        NSDictionary *session = CFBridgingRelease(CGSessionCopyCurrentDictionary());
        NSNumber *console = session[(__bridge NSString *)kCGSessionOnConsoleKey];
        NSNumber *uid = session[(__bridge NSString *)kCGSessionUserIDKey];
        NSNumber *loggedIn = session[(__bridge NSString *)kCGSessionLoginDoneKey];
        return console.boolValue && loggedIn.boolValue && uid && uid.unsignedIntValue == geteuid();
    }
}

bool oshioki_ledger_console(int fd, pid_t peer) {
    audit_token_t self_token, peer_token;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    socklen_t length = sizeof(peer_token);
    if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_token, &count) != KERN_SUCCESS
        || getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &peer_token, &length) != 0
        || length != sizeof(peer_token)) {
        return false;
    }
    // audit_token_to_au32's layout in Darwin: auid, euid, egid, ruid,
    // rgid, pid, asid, pidversion.
    if (peer_token.val[0] != geteuid() || peer_token.val[1] != geteuid()
        || peer_token.val[5] != (uint32_t)peer
        || self_token.val[6] != peer_token.val[6]) {
        return false;
    }
    return oshioki_ledger_console_active();
}


pid_t oshioki_ledger_frontmost(void) {
    @autoreleasepool {
        return NSWorkspace.sharedWorkspace.frontmostApplication.processIdentifier;
    }
}

static bool audit_for_pid(pid_t pid, audit_token_t *token) {
    mach_port_name_t name = MACH_PORT_NULL;
    if (pid <= 1 || task_name_for_pid(mach_task_self(), pid, &name) != KERN_SUCCESS
        || !MACH_PORT_VALID(name)) return false;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t status = task_info(name, TASK_AUDIT_TOKEN, (task_info_t)token, &count);
    mach_port_deallocate(mach_task_self(), name);
    return status == KERN_SUCCESS && count == TASK_AUDIT_TOKEN_COUNT
        && token->val[5] == (uint32_t)pid && token->val[1] == geteuid();
}

static CFStringRef const RexServerRequirement =
    CFSTR("anchor apple generic and identifier \"com.superlogical.rex.server\""
          " and certificate leaf[subject.OU] = \"AG92C3PT77\"");
static CFStringRef const RexAppRequirement =
    CFSTR("anchor apple generic and identifier \"com.superlogical.rex\""
          " and certificate leaf[subject.OU] = \"AG92C3PT77\"");

static bool signature_matches(pid_t pid, CFStringRef requirement_text) {
    @autoreleasepool {
        audit_token_t audit, after;
        if (!audit_for_pid(pid, &audit)) return false;
        NSDictionary *attributes = @{
            (__bridge NSString *)kSecGuestAttributeAudit: [NSData dataWithBytes:&audit length:sizeof(audit)],
        };
        SecCodeRef code = NULL;
        SecRequirementRef requirement = NULL;
        bool valid = SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                                   kSecCSDefaultFlags, &code) == errSecSuccess
            && SecRequirementCreateWithString(requirement_text, kSecCSDefaultFlags, &requirement) == errSecSuccess
            && SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess
            && audit_for_pid(pid, &after) && memcmp(&audit, &after, sizeof(audit)) == 0;
        if (requirement) CFRelease(requirement);
        if (code) CFRelease(code);
        return valid;
    }
}

bool oshioki_ledger_rex_server(pid_t pid) {
    return signature_matches(pid, RexServerRequirement);
}

bool oshioki_ledger_apple_terminal(pid_t pid) {
    return signature_matches(pid, CFSTR("anchor apple and identifier \"com.apple.Terminal\""));
}

bool oshioki_ledger_rex_frontmost(void) {
    pid_t pid = oshioki_ledger_frontmost();
    return signature_matches(pid, RexAppRequirement)
        && oshioki_ledger_frontmost() == pid;
}

uint64_t oshioki_ledger_sleep_ticks(void) {
    const uint64_t awake = mach_absolute_time();
    const uint64_t slept = mach_continuous_time() - awake;
    mach_timebase_info_data_t scale = {0};
    if (mach_timebase_info(&scale) != KERN_SUCCESS || scale.denom == 0) return 0;
    return (uint64_t)(((__uint128_t)slept * scale.numer) / scale.denom);
}

bool oshioki_ledger_tmux_socket(pid_t pid, char *path, size_t len) {
    struct proc_fdinfo descriptors[2048];
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, descriptors, sizeof(descriptors));
    if (bytes <= 0 || bytes >= (int)sizeof(descriptors)) return false;
    bool found = false;
    for (size_t i = 0; i < (size_t)bytes / sizeof(*descriptors); i++) {
        if (descriptors[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo socket = {0};
        if (proc_pidfdinfo(pid, descriptors[i].proc_fd, PROC_PIDFDSOCKETINFO, &socket,
                           sizeof(socket)) != sizeof(socket)) return false;
        if (socket.psi.soi_kind != SOCKINFO_UN || !(socket.psi.soi_options & SO_ACCEPTCONN)) continue;
        struct sockaddr_un *address = &socket.psi.soi_proto.pri_un.unsi_addr.ua_sun;
        size_t size = strnlen(address->sun_path, sizeof(address->sun_path));
        if (found || size == sizeof(address->sun_path) || size >= len || address->sun_path[0] != '/') {
            return false;
        }
        memcpy(path, address->sun_path, size + 1);
        found = true;
    }
    return found;
}
