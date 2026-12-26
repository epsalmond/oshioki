// Exercise the production audit-token verifier without launching Rex or Ledger.
#import "../src/ledger_terminal.m"

static bool compiles(CFStringRef requirement_text) {
    SecRequirementRef requirement = NULL;
    OSStatus status = SecRequirementCreateWithString(requirement_text, kSecCSDefaultFlags, &requirement);
    if (requirement) CFRelease(requirement);
    return status == errSecSuccess;
}

enum { SampleCount = 60 };

static int compare_ticks(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static void print_timing(const char *name, uint64_t ticks[SampleCount], double ms_per_tick) {
    qsort(ticks, SampleCount, sizeof(*ticks), compare_ticks);
    double median = (ticks[SampleCount / 2 - 1] + ticks[SampleCount / 2]) / 2.0;
    printf("%s %.3f/%.3f ms", name, median * ms_per_tick, ticks[SampleCount - 1] * ms_per_tick);
}

int main(void) {
    @autoreleasepool {
        if (!compiles(RexServerRequirement) || !compiles(RexAppRequirement)) {
            fputs("a Rex signing requirement did not compile\n", stderr);
            return 1;
        }
        NSTask *child = [NSTask new];
        child.executableURL = [NSURL fileURLWithPath:@"/bin/sleep"];
        child.arguments = @[@"15"];
        if (![child launchAndReturnError:nil]) {
            fputs("could not launch the signed system fixture\n", stderr);
            return 1;
        }
        pid_t pid = child.processIdentifier;
        CFStringRef requirement_text = CFSTR("anchor apple and identifier \"com.apple.sleep\"");
        bool matched = signature_matches(pid, requirement_text);
        bool wrong_identifier = signature_matches(pid, CFSTR("anchor apple and identifier \"com.apple.cat\""));
        uint64_t ordinary[SampleCount], signature[SampleCount];
        for (size_t sample = 0; sample < SampleCount; sample++) {
            struct LedgerProcess observed = {0};
            uint64_t start = mach_absolute_time();
            bool live = oshioki_ledger_process(pid, &observed);
            (void)oshioki_ledger_frontmost();
            ordinary[sample] = mach_absolute_time() - start;
            start = mach_absolute_time();
            bool verified = signature_matches(pid, requirement_text);
            signature[sample] = mach_absolute_time() - start;
            matched &= live && verified;
        }
        [child terminate];
        [child waitUntilExit];
        if (!matched || wrong_identifier) {
            fputs("audit-token verification failed the signed process checks\n", stderr);
            return 1;
        }
        mach_timebase_info_data_t scale = {0};
        if (mach_timebase_info(&scale) != KERN_SUCCESS || scale.denom == 0) return 1;
        double ms_per_tick = (double)scale.numer / scale.denom / 1000000.0;
        printf("Ledger terminal checks passed. %d samples, median/max: ", SampleCount);
        print_timing("process and front app", ordinary, ms_per_tick);
        printf(", ");
        print_timing("audit-token signature", signature, ms_per_tick);
        putchar('\n');
    }
    return 0;
}
