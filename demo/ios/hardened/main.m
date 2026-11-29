// Hardened reference (iOS, Objective-C): the same features done carefully. The build renames the N_ classes to
// short names, strips local symbols, turns the stack protector on and signs without get-task-allow.
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <dlfcn.h>

typedef int (*ptrace_fn)(int, pid_t, caddr_t, int);

static BOOL N_jailbroken(void) {
    NSArray *paths = @[@"/Applications/Cydia.app", @"/Library/MobileSubstrate/MobileSubstrate.dylib",
                       @"/private/var/lib/apt", @"/usr/sbin/sshd"];
    for (NSString *p in paths) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:p]) {
            return YES;
        }
    }
    return NO;
}

static void N_deny_debugger(void) {
    ptrace_fn fn = (ptrace_fn)dlsym(RTLD_DEFAULT, "ptrace");
    if (fn) {
        fn(31 /* PT_DENY_ATTACH */, 0, 0, 0);
    }
}

@interface N_Account : NSObject <NSURLSessionDelegate>
- (NSData *)derive:(NSString *)password salt:(NSData *)salt;
- (void)store:(NSData *)token;
@end

@implementation N_Account
- (NSData *)derive:(NSString *)password salt:(NSData *)salt {
    NSMutableData *out = [NSMutableData dataWithLength:32];
    CCKeyDerivationPBKDF(kCCPBKDF2, password.UTF8String, strlen(password.UTF8String), salt.bytes, salt.length,
                         kCCPRFHmacAlgSHA256, 310000, out.mutableBytes, out.length);
    return out;
}
- (void)store:(NSData *)token {
    NSDictionary *item = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                           (__bridge id)kSecAttrAccount: @"token",
                           (__bridge id)kSecValueData: token,
                           (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
    SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}
- (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
 completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completion {
    SecTrustRef trust = challenge.protectionSpace.serverTrust;
    CFErrorRef err = NULL;
    BOOL ok = SecTrustEvaluateWithError(trust, &err);
    if (ok) {
        completion(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:trust]);
    } else {
        completion(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    }
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        N_deny_debugger();
        if (N_jailbroken() || NSClassFromString(@"DCAppAttestService") == nil) {
            return 1;
        }
        N_Account *a = [N_Account new];
        [a store:[a derive:@"demo" salt:[NSData dataWithBytes:"0123456789abcdef" length:16]]];
        NSURLSession *s = [NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration ephemeralSessionConfiguration]
                                                        delegate:a delegateQueue:nil];
        [[s dataTaskWithURL:[NSURL URLWithString:@"https://api.demo.invalid/v1/login"]] resume];
    }
    return 0;
}
