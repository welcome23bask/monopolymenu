#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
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

static void *(*p_domain_get)(void);
static void **(*p_get_assemblies)(void *domain, size_t *size);
static void *(*p_assembly_get_image)(void *asm_);
static int (*p_image_get_class_count)(void *image);
static void *(*p_image_get_class)(void *image, int idx);
static const char *(*p_class_get_name)(void *klass);
static void *(*p_class_get_method_from_name)(void *klass, const char *name, int args);
static void (*p_thread_attach)(void *domain);

static UILabel *gLabel;
static UIWindow *gWin;
static void (*orig_setRoll)(void *self, void *arr);
static BOOL gSetupDone;

static void (*orig_supported)(void);
static void (*orig_requestToken)(void *a, void *b, bool c, void *d, void *e);
static void (*orig_generateToken)(void *self, void *req, void *handler, bool renew);
static void (*orig_reportWhenReady)(void *self);
static void (*orig_postReport)(void *self);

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

static bool hook_supported(void) {
    logLine(@"isIntegrityCheckSupported called -> true");
    return true;
}

static void hook_requestToken(void *a, void *b, bool c, void *d, void *e) {
    logLine(@"RequestToken called");
    if (orig_requestToken) orig_requestToken(a, b, c, d, e);
}

static void hook_generateToken(void *self, void *req, void *handler, bool renew) {
    logLine([NSString stringWithFormat:@"GenerateToken renew=%d", renew]);
    if (orig_generateToken) orig_generateToken(self, req, handler, renew);
}

static void hook_reportWhenReady(void *self) {
    logLine(@"ReportWhenReady called");
    if (orig_reportWhenReady) orig_reportWhenReady(self);
}

static void hook_postReport(void *self) {
    logLine(@"PostReport called");
    if (orig_postReport) orig_postReport(self);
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

static void hookIntegrity(void) {
    @try {
        Class pv = NSClassFromString(@"AMFIPathValidator_ios");
        if (pv) {
            Method m = class_getInstanceMethod(pv, NSSelectorFromString(@"validateWithError:"));
            if (m) {
                method_setImplementation(m, imp_implementationWithBlock(^BOOL(id me, void *err) {
                    logLine(@"AMFI validate -> YES");
                    return YES;
                }));
            }
            Method m2 = class_getInstanceMethod(pv, NSSelectorFromString(@"isValid"));
            if (m2) {
                method_setImplementation(m2, imp_implementationWithBlock(^BOOL(id me) {
                    logLine(@"AMFI isValid -> YES");
                    return YES;
                }));
            }
        }
        logLine(@"AMFI hooked");
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"int exc %@", e.reason]);
    }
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

        void *bridge = findClass("IntegrityIosBridge");
        logLine([NSString stringWithFormat:@"IntegrityIosBridge=%p", bridge]);
        if (bridge) {
            MethodInfo *ms = p_class_get_method_from_name(bridge, "get_IsIntegrityCheckSupported", 0);
            if (ms) {
                orig_supported = *(void **)ms;
                *(void **)ms = (void *)hook_supported;
                logLine(@"hooked IsIntegrityCheckSupported");
            } else {
                logLine(@"IsIntegrityCheckSupported missing");
            }
            MethodInfo *mr = p_class_get_method_from_name(bridge, "RequestToken", 5);
            if (mr) {
                orig_requestToken = *(void **)mr;
                *(void **)mr = (void *)hook_requestToken;
                logLine(@"hooked RequestToken");
            } else {
                logLine(@"RequestToken missing");
            }
        }

        void *rep = findClass("IntegrityReporterIos");
        logLine([NSString stringWithFormat:@"IntegrityReporterIos=%p", rep]);
        if (rep) {
            MethodInfo *mg = p_class_get_method_from_name(rep, "GenerateToken", 3);
            if (mg) {
                orig_generateToken = *(void **)mg;
                *(void **)mg = (void *)hook_generateToken;
                logLine(@"hooked GenerateToken");
            } else {
                logLine(@"GenerateToken missing");
            }
        }

        void *is = findClass("IntegrityService");
        if (is) {
            MethodInfo *m1 = p_class_get_method_from_name(is, "ReportWhenReady", 0);
            if (m1) { orig_reportWhenReady = *(void **)m1; *(void **)m1 = (void *)hook_reportWhenReady; logLine(@"hooked ReportWhenReady"); }
            MethodInfo *m2 = p_class_get_method_from_name(is, "PostReport", 0);
            if (m2) { orig_postReport = *(void **)m2; *(void **)m2 = (void *)hook_postReport; logLine(@"hooked PostReport"); }
        }

        void *k = findClass("RollClientActionV2");
        if (k) {
            MethodInfo *mr2 = p_class_get_method_from_name(k, "set_RollResult", 1);
            if (mr2) {
                orig_setRoll = *(void **)mr2;
                *(void **)mr2 = (void *)hook_setRoll;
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
    hookIntegrity();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        NSTimer *t = [NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *tt) {
            if (!gSetupDone) setup();
            if (gSetupDone) [tt invalidate];
        }];
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
}
