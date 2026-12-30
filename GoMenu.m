#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>

static void logLine(NSString *s) {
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

static int dumpIntegrity(void) {
    int hits = 0;
    @try {
        uint32_t n = _dyld_image_count();
        for (uint32_t i = 0; i < n; i++) {
            const char *nm = _dyld_get_image_name(i);
            if (nm && (strstr(nm, "withbuddies") || strstr(nm, "Playgami") ||
                       strstr(nm, "integrity") || strstr(nm, "Integrity")))
                logLine([NSString stringWithFormat:@"IMG %s", nm]);
        }
        int total = objc_getClassList(NULL, 0);
        if (total <= 0) return 0;
        __unsafe_unretained Class *cls = (__unsafe_unretained Class *)malloc(sizeof(Class) * total);
        if (!cls) return 0;
        total = objc_getClassList(cls, total);
        for (int i = 0; i < total; i++) {
            const char *img = class_getImageName(cls[i]);
            if (!img) continue;
            if (strstr(img, "withbuddies") || strstr(img, "Playgami") ||
                strstr(img, "integrity") || strstr(img, "Integrity")) {
                logLine([NSString stringWithFormat:@"CLS %s", class_getName(cls[i])]);
                unsigned int mn = 0;
                Method *ms = class_copyMethodList(cls[i], &mn);
                for (unsigned int j = 0; j < mn && j < 20; j++)
                    logLine([NSString stringWithFormat:@"  - %@", NSStringFromSelector(method_getName(ms[j]))]);
                free(ms);
                Class mc = object_getClass(cls[i]);
                ms = class_copyMethodList(mc, &mn);
                for (unsigned int j = 0; j < mn && j < 20; j++)
                    logLine([NSString stringWithFormat:@"  + %@", NSStringFromSelector(method_getName(ms[j]))]);
                free(ms);
                hits++;
                if (hits > 14) break;
            }
        }
        free((void *)cls);
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"integrity exc %@", e.reason]);
    }
    logLine([NSString stringWithFormat:@"integrity classes=%d", hits]);
    return hits;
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

        logLine([NSString stringWithFormat:@"sym domain=%d asms=%d img=%d cnt=%d cls=%d name=%d meth=%d attach=%d",
                 p_domain_get != NULL, p_get_assemblies != NULL, p_assembly_get_image != NULL,
                 p_image_get_class_count != NULL, p_image_get_class != NULL,
                 p_class_get_name != NULL, p_class_get_method_from_name != NULL, p_thread_attach != NULL]);

        if (!p_domain_get || !p_class_get_method_from_name) { logLine(@"missing core syms"); return; }

        void *dom = p_domain_get();
        if (p_thread_attach) p_thread_attach(dom);

        void *k = findClass("RollClientActionV2");
        logLine([NSString stringWithFormat:@"class=%p", k]);
        if (!k) return;

        MethodInfo *m = p_class_get_method_from_name(k, "set_RollResult", 1);
        logLine([NSString stringWithFormat:@"method=%p", m]);
        if (!m) return;

        orig_setRoll = *(void **)m;
        *(void **)m = (void *)hook_setRoll;
        logLine(@"hooked set_RollResult");
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"exc %@", e.reason]);
    }
}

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
        gWin = [[UIWindow alloc] initWithWindowScene:sc];
        gWin.windowLevel = UIWindowLevelAlert + 102;
        gWin.backgroundColor = UIColor.clearColor;
        gWin.frame = CGRectMake(0, 0, 320, 60);
        gWin.rootViewController = [UIViewController new];
        gWin.rootViewController.view.userInteractionEnabled = NO;
        gWin.hidden = NO;

        gLabel = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, 320, 60)];
        gLabel.text = @"NEXT ROLL: -";
        gLabel.textColor = UIColor.greenColor;
        gLabel.font = [UIFont boldSystemFontOfSize:22];
        gLabel.textAlignment = NSTextAlignmentCenter;
        gLabel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gLabel];
        logLine(@"overlay built");
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    hookCloudKit();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        int n = dumpIntegrity();
        updateLabel([NSString stringWithFormat:@"INT %d", n]);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        logLine(@"start");
        setup();
        buildOverlay();
    });
}
