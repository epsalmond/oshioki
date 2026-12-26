// Exercise the production audit-token verifier without launching Rex or Ledger.
#import "../src/ledger_terminal.m"

static bool compiles(CFStringRef requirement_text) {
    SecRequirementRef requirement = NULL;
    OSStatus status = SecRequirementCreateWithString(requirement_text, kSecCSDefaultFlags, &requirement);
    if (requirement) CFRelease(requirement);
    return status == errSecSuccess;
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
        bool matched = signature_matches(pid, CFSTR("anchor apple and identifier \"com.apple.sleep\""));
        bool wrong_identifier = signature_matches(pid, CFSTR("anchor apple and identifier \"com.apple.cat\""));
        [child terminate];
        [child waitUntilExit];
        if (!matched || wrong_identifier) {
            fputs("audit-token verification failed the signed process checks\n", stderr);
            return 1;
        }
        puts("Ledger terminal signing requirements and signed process checks passed");
    }
    return 0;
}
