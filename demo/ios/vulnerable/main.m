// VULNERABLE demo (iOS, Objective-C): readable names, secrets in strings, keychain items readable while locked,
// no pinning, no jailbreak or debugger checks, MD5, the token in the log. Every secret is fake.
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>

static NSString *const kAwsAccessKey = @"AKIA" @"DEMO0FAKE1KEY2XY";
static NSString *const kApiToken = @"eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZW1vIiwiYWRtaW4iOnRydWV9.c2lnbmF0dXJl";

@interface CustomerAccountManager : NSObject
- (NSString *)hashPassword:(NSString *)password;
- (void)storeToken:(NSString *)token;
- (NSURL *)endpoint;
@end

@implementation CustomerAccountManager
- (NSString *)hashPassword:(NSString *)password {
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    const char *bytes = [password UTF8String];
    CC_MD5(bytes, (CC_LONG)strlen(bytes), digest);
    return [[NSData dataWithBytes:digest length:CC_MD5_DIGEST_LENGTH] base64EncodedStringWithOptions:0];
}
- (void)storeToken:(NSString *)token {
    NSLog(@"storing token %@", token);
    [[NSUserDefaults standardUserDefaults] setObject:token forKey:@"auth_token"];
    NSDictionary *item = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                           (__bridge id)kSecAttrAccount: @"token",
                           (__bridge id)kSecValueData: [token dataUsingEncoding:NSUTF8StringEncoding],
                           (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAlways};
    SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}
- (NSURL *)endpoint {
    return [NSURL URLWithString:@"http://api.demo.invalid/v1/login"];
}
@end

@interface PaymentViewController : NSObject
- (BOOL)checkPin:(NSString *)pin;
@end

@implementation PaymentViewController
- (BOOL)checkPin:(NSString *)pin {
    return [pin isEqualToString:@"1234"];
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        CustomerAccountManager *m = [CustomerAccountManager new];
        [m storeToken:kApiToken];
        NSLog(@"%@ %@ %d", [m hashPassword:@"demo"], kAwsAccessKey, [[PaymentViewController new] checkPin:@"0000"]);
        NSURLSession *s = [NSURLSession sharedSession];
        [[s dataTaskWithURL:[m endpoint]] resume];
    }
    return 0;
}
