#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <libkern/OSCacheControl.h>
#import <time.h>
#import <string.h>

static NSMutableString *gLog;

static void logLine(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendFormat:@"%@\n", s];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 12000) old = [old substringFromIndex:old.length - 12000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

typedef void *Il2CppClass;
typedef void *MethodInfo;
typedef kern_return_t (*fn_protect)(vm_map_t, uintptr_t, vm_size_t, boolean_t, vm_prot_t);

static void *(*p_domain_get)(void);
static void **(*p_get_assemblies)(void *domain, size_t *size);
static void *(*p_assembly_get_image)(void *asm_);
static int (*p_image_get_class_count)(void *image);
static void *(*p_image_get_class)(void *image, int idx);
static const char *(*p_class_get_name)(void *klass);
static void *(*p_class_get_method_from_name)(void *klass, const char *name, int args);
static void (*p_thread_attach)(void *domain);
static fn_protect p_protect;

static UILabel *gLabel;
static UIWindow *gWin;
static void (*orig_setRoll)(void *self, void *arr);
static BOOL gSetupDone;

static void updateLabel(NSString *t) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gLabel) gLabel.text = t; });
}

static void hook_setRoll(void *self, void *arr) {
    if (arr) {
        int len = *(int *)((char *)arr + 0x18);
        int *data = (int *)((char *)arr + 0x20);
        if (len > 0 && len < 8) {
            NSMutableString *s = [NSMutableString stringWithString:@"NEXT ROLL: "];
            for (int i = 0; i < len; i++) [s appendFormat:@"%d ", data[i]];
            logLine(s);
            updateLabel(s);
        }
    }
    orig_setRoll(self, arr);
}

static void *findClass(const char *name) {
    if (!p_get_assemblies || !p_assembly_get_image || !p_image_get_class_count ||
        !p_image_get_class || !p_class_get_name || !p_domain_get) return NULL;
    size_t n = 0;
    void **asms = p_get_assemblies(p_domain_get(), &n);
    if (!asms) return NULL;
    for (size_t i = 0; i < n; i++) {
        void *img = p_assembly_get_image(asms[i]);
        if (!img) continue;
        int c = p_image_get_class_count(img);
        for (int j = 0; j < c; j++) {
            void *k = p_image_get_class(img, j);
            const char *nm = k ? p_class_get_name(k) : NULL;
            if (nm && strcmp(nm, name) == 0) return k;
        }
    }
    return NULL;
}

static uintptr_t unitySlide(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "UnityFramework")) {
            uintptr_t hdr = (uintptr_t)_dyld_get_image_header(i);
            uintptr_t slide = (uintptr_t)_dyld_get_image_vmaddr_slide(i);
            logLine([NSString stringWithFormat:@"img %s hdr=%p slide=%p", nm, (void *)hdr, (void *)slide]);
            return slide;
        }
    }
    return 0;
}

static BOOL patchVA(uintptr_t va, const uint32_t *insns, int count, const char *name) {
    uint32_t orig[2] = {0, 0};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)va, 8, (vm_address_t)orig, &got) != KERN_SUCCESS || got < 4) {
        logLine([NSString stringWithFormat:@"patch %s unreadable at %p", name, (void *)va]);
        return NO;
    }
    logLine([NSString stringWithFormat:@"patch %s @ %p orig=%08x %08x", name, (void *)va, orig[0], orig[1]]);
    if (!p_protect) { logLine(@"no protect fn"); return NO; }
    uintptr_t page = va & ~(uintptr_t)(vm_page_size - 1);
    kern_return_t kr = p_protect(mach_task_self(), page, vm_page_size, 0,
                                 VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        logLine([NSString stringWithFormat:@"patch %s protect kr=%d", name, kr]);
        return NO;
    }
    memcpy((void *)va, insns, (size_t)count * 4);
    sys_icache_invalidate((void *)va, (size_t)count * 4);
    logLine([NSString stringWithFormat:@"patch %s ok", name]);
    return YES;
}

static void hookCloudKit(void) {
    @try {
        Class ck = NSClassFromString(@"CKContainer");
        if (!ck) { logLine(@"CKContainer missing"); return; }
        Method m = class_getClassMethod(ck, NSSelectorFromString(@"defaultContainer"));
        if (m) {
            method_setImplementation(m, imp_implementationWithBlock(^id(id self) {
                logLine(@"CK defaultContainer -> nil");
                return nil;
            }));
        }
        Method m2 = class_getClassMethod(ck, NSSelectorFromString(@"containerWithIdentifier:"));
        if (m2) {
            method_setImplementation(m2, imp_implementationWithBlock(^id(id self, id ident) {
                logLine([NSString stringWithFormat:@"CK containerWithIdentifier %@ -> nil", ident]);
                return nil;
            }));
        }
        logLine(@"CloudKit hooked");
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"CK exc %@", e.reason]);
    }
}

static void setTrustPrefs(void) {
    @try {
        long long ticks = ((long long)time(NULL) + 62135596800LL) * 10000000LL;
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:@(ticks) forKey:@"WBCS.Int.LastAppSRT"];
        [ud setObject:@(ticks) forKey:@"WBCS.Int.LastDevSRT"];
        [ud synchronize];
        logLine([NSString stringWithFormat:@"set trust prefs ticks=%lld", ticks]);
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"prefs exc %@", e.reason]);
    }
}

static void patchIntegrity(void) {
    p_protect = (fn_protect)dlsym(RTLD_DEFAULT, "vm_protect");
    if (!p_protect) p_protect = (fn_protect)dlsym(RTLD_DEFAULT, "mach_vm_protect");
    logLine([NSString stringWithFormat:@"protect fn=%p", p_protect]);
    if (!p_protect) return;

    uintptr_t slide = unitySlide();
    if (!slide) { logLine(@"no unity slide"); return; }

    uint32_t zero[] = { 0xD2800000, 0xD65F03C0 }; // mov x0, #0 ; ret
    uint32_t one[]  = { 0x52800020, 0xD65F03C0 }; // mov w0, #1 ; ret
    uint32_t ret[]  = { 0xD65F03C0 };              // ret

    patchVA(slide + 0x5FD16BC, zero, 2, "ElapsedSinceTrustProven");
    patchVA(slide + 0x5FD1D74, one, 2, "HasReportedThisSession");
    patchVA(slide + 0x5FD07A8, ret, 1, "Report");
    patchVA(slide + 0x5FD1F44, ret, 1, "PostReport");
    patchVA(slide + 0x5FD2230, ret, 1, "HandleReportResponse");
}

static void setup(void) {
    @try {
        p_domain_get = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
        p_get_assemblies = dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
        p_assembly_get_image = dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
        p_image_get_class_count = dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
        p_image_get_class = dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
        p_class_get_name = dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
        p_class_get_method_from_name = dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
        p_thread_attach = dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");

        if (!p_domain_get || !p_class_get_method_from_name) return;
        void *dom = p_domain_get();
        if (!dom) return;
        if (p_thread_attach) p_thread_attach(dom);

        void *k = findClass("RollClientActionV2");
        if (k) {
            MethodInfo *mr = p_class_get_method_from_name(k, "set_RollResult", 1);
            if (mr) {
                orig_setRoll = *(void **)mr;
                *(void **)mr = (void *)hook_setRoll;
                logLine(@"hooked set_RollResult");
            }
        }
        gSetupDone = YES;
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"exc %@", e.reason]);
    }
}

@interface MMBtn : NSObject
- (void)copyTapped:(id)s;
@end
@implementation MMBtn
- (void)copyTapped:(id)s {
    UIPasteboard.generalPasteboard.string = gLog ?: @"";
    updateLabel(@"COPIED");
}
@end
static MMBtn *gBtn;

@interface MMWindow : UIWindow
@end
@implementation MMWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *v = [super hitTest:point withEvent:event];
    if ([v isKindOfClass:UIButton.class]) return v;
    return nil;
}
@end

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static int gTries;

static void buildOverlay(void) {
    @try {
        UIWindowScene *sc = activeScene();
        if (!sc) {
            if (gTries++ < 60)
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ buildOverlay(); });
            return;
        }
        gWin = [[MMWindow alloc] initWithWindowScene:sc];
        gWin.windowLevel = UIWindowLevelAlert + 102;
        gWin.backgroundColor = UIColor.clearColor;
        gWin.frame = CGRectMake(0, 0, 320, 44);
        gWin.rootViewController = [UIViewController new];
        gWin.hidden = NO;

        gLabel = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, 240, 44)];
        gLabel.text = @"NEXT ROLL: -";
        gLabel.textColor = UIColor.greenColor;
        gLabel.font = [UIFont boldSystemFontOfSize:20];
        gLabel.textAlignment = NSTextAlignmentCenter;
        gLabel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gLabel];

        gBtn = [MMBtn new];
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.frame = CGRectMake(240, 0, 80, 44);
        [b setTitle:@"COPY" forState:UIControlStateNormal];
        [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        b.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [b addTarget:gBtn action:@selector(copyTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:b];

        logLine(@"overlay built");
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    hookCloudKit();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        NSTimer *t = [NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *tt) {
            if (!gSetupDone) setup();
            if (gSetupDone) [tt invalidate];
        }];
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ patchIntegrity(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
}
