#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <time.h>
#import <string.h>

static NSMutableString *gLog;

static void logLine(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendFormat:@"%@\n", s];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 14000) old = [old substringFromIndex:old.length - 14000];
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
static BOOL gSetupDone;
static void *gRollKlass;
static volatile BOOL gScanning;

static void updateLabel(NSString *t) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gLabel) gLabel.text = t; });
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

#pragma mark - safe memory helpers

static NSString *safeCStr(uintptr_t addr, size_t maxLen) {
    if (addr < 0x1000) return nil;
    char buf[64];
    size_t n = maxLen < sizeof(buf) - 1 ? maxLen : sizeof(buf) - 1;
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), addr, n, (vm_address_t)buf, &got) != KERN_SUCCESS) return nil;
    if (got == 0) return nil;
    buf[got] = 0;
    for (size_t i = 0; i < got; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7e) return nil;
    }
    return [NSString stringWithUTF8String:buf];
}

static NSString *klassNameOf(uintptr_t klassp) {
    if (klassp < 0x100000000ULL) return nil;
    uintptr_t namep = 0;
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), klassp + 0x10, 8, (vm_address_t)&namep, &got) != KERN_SUCCESS || got < 8) return nil;
    return safeCStr(namep, 48);
}

#pragma mark - gzip

typedef struct {
    const unsigned char *next_in;
    unsigned int avail_in;
    unsigned long total_in;
    unsigned char *next_out;
    unsigned int avail_out;
    unsigned long total_out;
    const char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    void *opaque;
    int data_type;
    unsigned long adler;
    unsigned long reserved;
} zstream_t;

static NSData *gunzipData(NSData *in) {
    if (in.length < 4) return nil;
    const uint8_t *b = in.bytes;
    if (!(b[0] == 0x1f && b[1] == 0x8b)) return nil;
    static void *h;
    static int (*init2)(zstream_t *, int, const char *, int);
    static int (*inf)(zstream_t *, int);
    static int (*zend)(zstream_t *);
    if (!h) {
        h = dlopen("/usr/lib/libz.1.dylib", RTLD_LAZY);
        if (!h) return nil;
        init2 = dlsym(h, "inflateInit2_");
        inf = dlsym(h, "inflate");
        zend = dlsym(h, "inflateEnd");
        if (!init2 || !inf || !zend) return nil;
    }
    zstream_t z;
    memset(&z, 0, sizeof(z));
    size_t cap = 1 << 20;
    unsigned char *out = malloc(cap);
    if (!out) return nil;
    z.next_in = b;
    z.avail_in = (unsigned)in.length;
    z.next_out = out;
    z.avail_out = (unsigned)cap;
    if (init2(&z, 15 + 32, "1.2.11", (int)sizeof(zstream_t)) != 0) { free(out); return nil; }
    int r = inf(&z, 4);
    size_t produced = cap - z.avail_out;
    zend(&z);
    if (r != 1) { free(out); return nil; }
    NSData *d = [NSData dataWithBytes:out length:produced];
    free(out);
    return d;
}

static NSString *hexOf(NSData *d, NSUInteger maxLen) {
    if (!d.length) return @"";
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length < maxLen ? d.length : maxLen;
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 3];
    for (NSUInteger i = 0; i < n; i++) [s appendFormat:@"%02x ", b[i]];
    return s;
}

static NSString *ascOf(NSData *d, NSUInteger maxLen) {
    if (!d.length) return @"";
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length < maxLen ? d.length : maxLen;
    NSMutableString *s = [NSMutableString stringWithCapacity:n];
    for (NSUInteger i = 0; i < n; i++) {
        uint8_t c = b[i];
        [s appendFormat:@"%c", (c >= 0x20 && c < 0x7f) ? c : '.'];
    }
    return s;
}

#pragma mark - integrity hooks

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

static void hookDeviceCheck(void) {
    @try {
        dlopen("/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck", RTLD_LAZY);

        Class dc = NSClassFromString(@"DCAppAttestService");
        if (dc) {
            Method ms = class_getClassMethod(dc, NSSelectorFromString(@"isSupported"));
            if (ms) {
                method_setImplementation(ms, imp_implementationWithBlock(^BOOL(id me) {
                    logLine(@"DCAppAttest isSupported -> YES");
                    return YES;
                }));
            }
            Method mg = class_getInstanceMethod(dc, NSSelectorFromString(@"generateKeyWithCompletionHandler:"));
            if (mg) {
                method_setImplementation(mg, imp_implementationWithBlock(^(id me, id handler) {
                    logLine(@"DCAppAttest generateKey (stalled)");
                }));
            }
            Method ma = class_getInstanceMethod(dc, NSSelectorFromString(@"attestKey:clientDataHash:completionHandler:"));
            if (ma) {
                method_setImplementation(ma, imp_implementationWithBlock(^(id me, NSString *keyId, NSData *hash, id handler) {
                    logLine([NSString stringWithFormat:@"DCAppAttest attestKey STALLED %@", keyId ?: @"-"]);
                }));
            }
            logLine(@"DCAppAttestService hooked (stall)");
        }
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"DC exc %@", e.reason]);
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

#pragma mark - object probe / scan

static uintptr_t gProbed[64];
static int gProbedN;
static int gRawN;

static BOOL alreadyProbed(uintptr_t a) {
    for (int i = 0; i < gProbedN; i++) if (gProbed[i] == a) return YES;
    return NO;
}
static void markProbed(uintptr_t a) { if (gProbedN < 64) gProbed[gProbedN++] = a; }

static NSString *fieldKlassName(uintptr_t inst, int off, uintptr_t *outPtr, uintptr_t *outObj) {
    uintptr_t p = 0;
    vm_size_t g = 0;
    if (vm_read_overwrite(mach_task_self(), inst + off, 8, (vm_address_t)&p, &g) != KERN_SUCCESS || g < 8) return nil;
    if (p < 0x100000000ULL) return nil;
    uintptr_t kp = 0;
    if (vm_read_overwrite(mach_task_self(), p, 8, (vm_address_t)&kp, &g) != KERN_SUCCESS || g < 8) return nil;
    NSString *kn = klassNameOf(kp);
    if (!kn) return nil;
    if (outPtr) *outPtr = p;
    if (outObj) *outObj = kp;
    return kn;
}

static NSString *diceInField(uintptr_t inst, int off) {
    uintptr_t p = 0;
    NSString *kn = fieldKlassName(inst, off, &p, NULL);
    if (![kn containsString:@"Int32"]) return nil;
    vm_size_t g = 0;
    int32_t len = 0;
    if (vm_read_overwrite(mach_task_self(), p + 0x18, 4, (vm_address_t)&len, &g) != KERN_SUCCESS || g < 4) return nil;
    if (len < 1 || len > 8) return nil;
    int32_t v[8] = {0};
    if (vm_read_overwrite(mach_task_self(), p + 0x20, 4 * len, (vm_address_t)v, &g) != KERN_SUCCESS) return nil;
    for (int i = 0; i < len; i++) if (v[i] < 1 || v[i] > 6) return nil;
    NSMutableString *s = [NSMutableString stringWithFormat:@"NEXT ROLL: "];
    for (int i = 0; i < len; i++) [s appendFormat:@"%d ", v[i]];
    return s;
}

static void probeInstance(uintptr_t inst) {
    if (gRawN < 10) {
        gRawN++;
        uint8_t raw[0xE8];
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), inst + 0x10, sizeof(raw), (vm_address_t)raw, &got) == KERN_SUCCESS && got == sizeof(raw)) {
            NSMutableString *r = [NSMutableString string];
            for (int i = 0; i < 0xE8; i += 8) {
                uintptr_t v;
                memcpy(&v, raw + i, 8);
                if (v) [r appendFormat:@"%03x=%016lx ", 0x10 + i, (unsigned long)v];
            }
            logLine([NSString stringWithFormat:@"raw inst=%p %@", (void *)inst, r]);
        }
    }
    NSMutableString *s = [NSMutableString string];
    for (int off = 0x10; off <= 0xF0; off += 8) {
        uintptr_t p = 0;
        NSString *kn = fieldKlassName(inst, off, &p, NULL);
        if (!kn) continue;
        [s appendFormat:@"%03x=%p:%@ ", off, (void *)p, kn];
        if ([kn containsString:@"Int32"]) {
            vm_size_t g = 0;
            int32_t len = 0;
            if (vm_read_overwrite(mach_task_self(), p + 0x18, 4, (vm_address_t)&len, &g) == KERN_SUCCESS && len > 0 && len <= 16) {
                int32_t v[16] = {0};
                if (vm_read_overwrite(mach_task_self(), p + 0x20, 4 * len, (vm_address_t)v, &g) == KERN_SUCCESS) {
                    [s appendFormat:@"len=%d[", len];
                    for (int i = 0; i < len; i++) [s appendFormat:@"%d ", v[i]];
                    [s appendString:@"] "];
                }
            }
        }
    }
    logLine([NSString stringWithFormat:@"probe inst=%p %@", (void *)inst, s]);
}

static void scanForRollAction(void) {
    if (!gRollKlass || gScanning) return;
    gScanning = YES;
    void *klass = gRollKlass;
    const size_t CH = 1 << 20;
    uint8_t *buf = malloc(CH);
    if (!buf) { gScanning = NO; return; }
    vm_address_t addr = 0;
    vm_size_t size = 0;
    int found = 0, checked = 0;
    while (1) {
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t ic = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size,
                                        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &ic, &obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)) {
            vm_address_t a = addr;
            vm_size_t rem = size;
            while (rem > 0) {
                vm_size_t chunk = rem > CH ? CH : rem;
                vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), a, chunk, (vm_address_t)buf, &got) == KERN_SUCCESS && got >= 8) {
                    for (size_t off = 0; off + 8 <= got; off += 8) {
                        if (*(uintptr_t *)(buf + off) == (uintptr_t)klass) {
                            checked++;
                            uintptr_t inst = (uintptr_t)(a + off);
                            if (!alreadyProbed(inst)) {
                                markProbed(inst);
                                probeInstance(inst);
                            }
                            for (int f = 0x10; f <= 0xF0; f += 8) {
                                NSString *d = diceInField(inst, f);
                                if (d) {
                                    logLine([NSString stringWithFormat:@"%@ inst=%p off=%03x", d, (void *)inst, f]);
                                    updateLabel(d);
                                    found++;
                                }
                            }
                        }
                    }
                }
                a += chunk;
                rem -= chunk;
            }
        }
        addr += size;
    }
    free(buf);
    logLine([NSString stringWithFormat:@"scan done: found=%d klass hits=%d", found, checked]);
    gScanning = NO;
}

static volatile int gPendingScans;

static void scheduleScans(void) {
    if (gPendingScans > 12) return;
    for (int i = 1; i <= 8; i++) {
        gPendingScans++;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * i * NSEC_PER_SEC)),
                       dispatch_get_global_queue(0, 0), ^{
            scanForRollAction();
            gPendingScans--;
        });
    }
}

#pragma mark - network log

static NSString *bodyText(NSData *d, NSUInteger maxLen) {
    if (!d.length) return @"";
    NSString *b = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    if (!b) return @"(binary)";
    if (b.length > maxLen) b = [[b substringToIndex:maxLen] stringByAppendingString:@"…"];
    return b;
}

static void logReq(NSURLRequest *req, NSData *body) {
    if (!req) return;
    NSString *h = req.URL.host ?: @"";
    NSString *p = req.URL.path ?: @"";
    if (p.length > 80) p = [p substringToIndex:80];
    logLine([NSString stringWithFormat:@"REQ %@ %@%@ blen=%lu", req.HTTPMethod ?: @"?", h, p, (unsigned long)(body.length ?: req.HTTPBody.length)]);
    if (body.length || req.HTTPBody.length) {
        NSData *b = body.length ? body : req.HTTPBody;
        logLine([NSString stringWithFormat:@"REQBODY %@", bodyText(b, 1200)]);
    }
}

static void logResp(NSURLRequest *req, NSURLResponse *resp, NSData *d, NSError *e) {
    NSString *h = req.URL.host ?: @"";
    NSString *p = req.URL.path ?: @"";
    if (p.length > 80) p = [p substringToIndex:80];
    NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
    logLine([NSString stringWithFormat:@"RESP %ld %@%@ len=%lu err=%ld", (long)code, h, p,
             (unsigned long)d.length, (long)(e ? e.code : 0)]);
    if (p.length && ([p containsString:@"clientactionsequences"] || [p containsString:@"roll"] || [p containsString:@"dice"])) {
        NSHTTPURLResponse *hr = [resp isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)resp : nil;
        logLine([NSString stringWithFormat:@"RHEAD ct=%@ ce=%@", hr.allHeaderFields[@"Content-Type"] ?: @"-", hr.allHeaderFields[@"Content-Encoding"] ?: @"-"]);
        logLine([NSString stringWithFormat:@"HEX %@", hexOf(d, 400)]);
        logLine([NSString stringWithFormat:@"ASC %@", ascOf(d, 400)]);
        NSData *gz = gunzipData(d);
        if (gz.length) {
            logLine([NSString stringWithFormat:@"GUNZIP len=%lu", (unsigned long)gz.length]);
            logLine([NSString stringWithFormat:@"GHEX %@", hexOf(gz, 600)]);
            logLine([NSString stringWithFormat:@"GASC %@", ascOf(gz, 600)]);
        }
        scheduleScans();
    }
}

@interface MMDlg : NSProxy
{
    id _t;
    NSMutableData *_acc;
    NSURLSessionTask *_accTask;
}
+ (instancetype)wrap:(id)t;
@end
@implementation MMDlg
+ (instancetype)wrap:(id)t {
    MMDlg *w = [MMDlg alloc];
    w->_t = t;
    return w;
}
- (BOOL)respondsToSelector:(SEL)s { return [_t respondsToSelector:s]; }
- (BOOL)conformsToProtocol:(Protocol *)p { return [_t conformsToProtocol:p]; }
- (BOOL)isKindOfClass:(Class)c { return [_t isKindOfClass:c]; }
- (BOOL)isMemberOfClass:(Class)c { return [_t isMemberOfClass:c]; }
- (id)methodSignatureForSelector:(SEL)s { return [_t methodSignatureForSelector:s]; }
- (void)forwardInvocation:(NSInvocation *)inv { [inv invokeWithTarget:_t]; }

- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveData:(NSData *)d {
    @synchronized (self) {
        if (_accTask != t) { _accTask = t; _acc = [NSMutableData new]; }
        if (d) [_acc appendData:d];
    }
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s dataTask:t didReceiveData:d];
}

- (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e {
    NSData *body = nil;
    @synchronized (self) { if (_accTask == t) body = [_acc copy]; }
    logResp(t.originalRequest, t.response, body, e);
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s task:t didCompleteWithError:e];
}
@end

static IMP o_ch, o_del, o_plain, o_sess, o_url_ch, o_url;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    logReq(req, req.HTTPBody);
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        logResp(req, r, d, e);
        if (ch) ch(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, req, wrap);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    logReq(req, req.HTTPBody);
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, req, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    logReq(req, req.HTTPBody);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, req);
}
static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    id d = del ? [MMDlg wrap:del] : del;
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, d, q);
}
static id h_url_ch(id self, SEL _cmd, NSURL *url, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    logLine([NSString stringWithFormat:@"REQ GET %@%@", url.host ?: @"", url.path ?: @""]);
    return ((id (*)(id, SEL, NSURL *, void (^)(NSData *, NSURLResponse *, NSError *)))o_url_ch)(self, _cmd, url, ch);
}
static id h_url(id self, SEL _cmd, NSURL *url) {
    logLine([NSString stringWithFormat:@"REQ GET %@%@", url.host ?: @"", url.path ?: @""]);
    return ((id (*)(id, SEL, NSURL *))o_url)(self, _cmd, url);
}

static void swizzle(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) return;
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}
static void swizzleClass(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getClassMethod(c, sel);
    if (!m) return;
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}

static void installNetHooks(void) {
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:completionHandler:), (IMP)h_ch, &o_ch);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:delegate:), (IMP)h_del, &o_del);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:), (IMP)h_plain, &o_plain);
    swizzle(NSURLSession.class, @selector(dataTaskWithURL:completionHandler:), (IMP)h_url_ch, &o_url_ch);
    swizzle(NSURLSession.class, @selector(dataTaskWithURL:), (IMP)h_url, &o_url);
    swizzleClass(NSURLSession.class, @selector(sessionWithConfiguration:delegate:delegateQueue:), (IMP)h_sess, &o_sess);
    logLine(@"net hooks installed");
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

        gRollKlass = findClass("RollClientActionV2");
        logLine([NSString stringWithFormat:@"RollClientActionV2 klass=%p selfcheck=%@",
                 gRollKlass, klassNameOf((uintptr_t)gRollKlass) ?: @"(null)"]);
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
        CGFloat H = UIScreen.mainScreen.bounds.size.height;
        gWin = [[MMWindow alloc] initWithWindowScene:sc];
        gWin.windowLevel = UIWindowLevelAlert + 102;
        gWin.backgroundColor = UIColor.clearColor;
        gWin.frame = CGRectMake(0, H - 130, 320, 44);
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
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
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
