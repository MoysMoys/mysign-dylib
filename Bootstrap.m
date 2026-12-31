// MYSign expiry.dylib constructor：只挂启动完成通知，绝不在 dyld 初始化阶段（App main() 之前）做网络/UIKit 调用。
// 宿主 App 可能在自己的代码里覆盖/swizzle NSURLSessionTask resume 等方法，而 dyld constructor
// 早于 App 自身的初始化：WeChat 8.0.76（iOS 26.6.1）实测 onlineCheck 里 task.resume() 会进入
// 微信实现的 resume（内部 [X sharedInstance] 返回 nil）→ EXC_BAD_ACCESS at 0x90，启动即闪退。
// 所以构造函数只注册 UIApplicationDidFinishLaunchingNotification，启动完成后再执行时效校验。
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>

extern void mysign_expiry_entry(void);

static void mysign_expiry_run_once(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mysign_expiry_entry();
    });
}

__attribute__((constructor))
static void mysign_expiry_ctor(void) {
    [[NSNotificationCenter defaultCenter]
        addObserverForName:UIApplicationDidFinishLaunchingNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(__unused NSNotification *note) {
        // 再延后 1 秒，确保宿主 App 启动流程里依赖的单例/初始化已完成。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            mysign_expiry_run_once();
        });
    }];

    // 兜底：极端情况下 didFinishLaunching 通知没等到，主队列开始运行后延时执行一次。
    dispatch_async(dispatch_get_main_queue(), ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            mysign_expiry_run_once();
        });
    });
}