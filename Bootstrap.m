// MYSign expiry.dylib constructor：在 App main() 之前触发时效校验。
#import <Foundation/Foundation.h>

extern void mysign_expiry_entry(void);

__attribute__((constructor))
static void mysign_expiry_ctor(void) {
    mysign_expiry_entry();
}
