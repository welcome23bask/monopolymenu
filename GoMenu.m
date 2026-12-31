#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <time.h>
#import <string.h>
#import <stdio.h>
#import <unistd.h>

static NSMutableString *gLog;
static NSFileHandle *gFH;

static void logInit(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    [[NSFileManager defaultManager] removeItemAtPath:p error:nil];
    [[NSFileManager defaultManager] createFileAtPath:p contents:nil attributes:nil];
    gFH = [NSFileHandle fileHandleForWritingAtPath:p];
}

static void logLine(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendFormat:@"%@\n", s];
    if (!gFH) return;
    NSData *d = [[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    @synchronized (gFH) { [gFH writeData:d]; }
}

static void logBig(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:s];
    if (!gFH) return;
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    @synchronized (gFH) { [gFH writeData:d]; }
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
static UILabel *gStat;
static UIWindow *gWin;
static BOOL gSetupDone;
static void *gRollKlass;
static volatile BOOL gScanning;

static void updateLabel(NSString *t) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gLabel) gLabel.text = t; });
}

static void updateStat(NSString *t, UIColor *c) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gStat) {
            gStat.text = t;
            if (c) gStat.textColor = c;
        }
    });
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

#pragma mark - hex helpers

static NSString *hexOf(NSData *d, NSUInteger maxLen) {
    if (!d.length) return @"";
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length < maxLen ? d.length : maxLen;
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 3];
    for (NSUInteger i = 0; i < n; i++) [s appendFormat:@"%02x ", b[i]];
    return s;
}

#pragma mark - inline body dump (only for the roll body)

static int gDumpN;

static void dumpBodyInline(NSData *body, NSString *tag) {
    const uint8_t *b = body.bytes;
    size_t n = body.length;
    gDumpN++;
    NSMutableString *out = [NSMutableString stringWithCapacity:n * 3 + 4096];
    [out appendFormat:@"\n===== BODY %@ #%d len=%zu =====\n## STRINGS\n", tag, gDumpN, n];
    size_t i = 0;
    while (i < n) {
        if (b[i] >= 0x20 && b[i] < 0x7f) {
            size_t s = i;
            while (i < n && b[i] >= 0x20 && b[i] < 0x7f) i++;
            if (i - s >= 4) {
                NSString *str = [[NSString alloc] initWithBytes:b + s length:(i - s) encoding:NSUTF8StringEncoding];
                if (str) [out appendFormat:@"%06zx %@\n", s, str];
            }
        } else i++;
    }
    [out appendString:@"## HEX\n"];

    size_t cap = n * 3 + (n / 16 + 2) * 10 + 64;
    char *hex = malloc(cap);
    if (hex) {
        size_t p = 0;
        static const char H[] = "0123456789abcdef";
        for (size_t off = 0; off < n; off += 16) {
            p += (size_t)snprintf(hex + p, cap - p, "%06zx ", off);
            size_t lim = (n - off < 16) ? (n - off) : 16;
            for (size_t k = 0; k < lim; k++) {
                uint8_t c = b[off + k];
                hex[p++] = H[c >> 4];
                hex[p++] = H[c & 15];
                hex[p++] = ' ';
            }
            hex[p++] = '\n';
        }
        hex[p] = 0;
        NSString *hx = [NSString stringWithUTF8String:hex];
        if (hx) [out appendString:hx];
        free(hex);
    }
    [out appendString:@"===== END BODY =====\n"];
    logBig(out);
    logLine([NSString stringWithFormat:@"DUMPED #%d len=%zu", gDumpN, n]);
}

static void logActionNames(NSData *body) {
    const uint8_t *b = body.bytes;
    NSUInteger n = body.length;
    NSUInteger i = 0;
    int shown = 0;
    while (i < n) {
        if (b[i] >= 0x20 && b[i] < 0x7f) {
            NSUInteger s = i;
            while (i < n && b[i] >= 0x20 && b[i] < 0x7f) i++;
            NSUInteger len = i - s;
            if (len >= 6 && len <= 64) {
                NSString *str = [[NSString alloc] initWithBytes:b + s length:len encoding:NSUTF8StringEncoding];
                if (str && [str containsString:@"ClientAction"]) {
                    if (shown < 30) {
                        shown++;
                        logLine([NSString stringWithFormat:@"ACT %lu %@", (unsigned long)s, str]);
                    }
                }
            }
        } else i++;
    }
    logLine([NSString stringWithFormat:@"ACTCOUNT %d len=%lu", shown, (unsigned long)n]);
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

#pragma mark - object scan (continuous)

static uintptr_t gProbed[128];
static int gProbedN;
static int gInstLogged;

static BOOL alreadyProbed(uintptr_t a) {
    for (int i = 0; i < gProbedN; i++) if (gProbed[i] == a) return YES;
    return NO;
}
static void markProbed(uintptr_t a) { if (gProbedN < 128) gProbed[gProbedN++] = a; }

static NSString *fieldKlassName(uintptr_t inst, int off, uintptr_t *outPtr) {
    uintptr_t p = 0;
    vm_size_t g = 0;
    if (vm_read_overwrite(mach_task_self(), inst + off, 8, (vm_address_t)&p, &g) != KERN_SUCCESS || g < 8) return nil;
    if (p < 0x100000000ULL) return nil;
    uintptr_t kp = 0;
    if (vm_read_overwrite(mach_task_self(), p, 8, (vm_address_t)&kp, &g) != KERN_SUCCESS || g < 8) return nil;
    NSString *kn = klassNameOf(kp);
    if (kn && outPtr) *outPtr = p;
    return kn;
}

static NSString *diceInField(uintptr_t inst, int off) {
    uintptr_t p = 0;
    NSString *kn = fieldKlassName(inst, off, &p);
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
    uint8_t raw[0xF0];
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), inst + 0x10, sizeof(raw), (vm_address_t)raw, &got) == KERN_SUCCESS && got == sizeof(raw)) {
        NSMutableString *r = [NSMutableString string];
        for (int i = 0; i < 0xF0; i += 8) {
            uintptr_t v;
            memcpy(&v, raw + i, 8);
            if (v) [r appendFormat:@"%03x=%016lx ", 0x10 + i, (unsigned long)v];
        }
        logLine([NSString stringWithFormat:@"INST %p %@", (void *)inst, r]);
    }
    NSMutableString *s = [NSMutableString string];
    for (int off = 0x10; off <= 0xF0; off += 8) {
        uintptr_t p = 0;
        NSString *kn = fieldKlassName(inst, off, &p);
        if (kn) [s appendFormat:@"%03x=%p:%@ ", off, (void *)p, kn];
    }
    logLine([NSString stringWithFormat:@"NAMES %p %@", (void *)inst, s]);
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
                            if (alreadyProbed(inst)) continue;
                            markProbed(inst);
                            if (gInstLogged < 40) {
                                gInstLogged++;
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
    if (found || checked) {
        logLine([NSString stringWithFormat:@"scan done: found=%d hits=%d", found, checked]);
    }
    gScanning = NO;
}

static void startScanLoop(void) {
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        while (1) {
            if (gRollKlass) scanForRollAction();
            usleep(150000);
        }
    });
}

#pragma mark - network log + request body capture

static NSData *drainStream(NSInputStream *st) {
    if (!st) return nil;
    if (st.streamStatus == NSStreamStatusNotOpen) [st open];
    NSMutableData *d = [NSMutableData new];
    uint8_t buf[8192];
    for (int i = 0; i < 8192; i++) {
        NSInteger n = [st read:buf maxLength:sizeof(buf)];
        if (n <= 0) break;
        [d appendBytes:buf length:(NSUInteger)n];
    }
    [st close];
    return d;
}

static BOOL isInterestingHost(NSString *h) {
    return [h containsString:@"withbuddies"] || [h containsString:@"tophat"];
}

static BOOL isActionPath(NSString *p) {
    return [p containsString:@"clientactionsequences"] || [p containsString:@"roll"] || [p containsString:@"dice"];
}

static void handleActionBody(NSData *body) {
    logActionNames(body);
    NSData *needle = [@"RollClientActionV2" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange r = [body rangeOfData:needle options:0 range:NSMakeRange(0, body.length)];
    if (r.location != NSNotFound) {
        logLine([NSString stringWithFormat:@"ROLLFOUND off=%lu len=%lu", (unsigned long)r.location, (unsigned long)body.length]);
        NSUInteger from = r.location > 64 ? r.location - 64 : 0;
        NSUInteger to = MIN(body.length, r.location + r.length + 400);
        NSData *ctx = [body subdataWithRange:NSMakeRange(from, to - from)];
        logLine([NSString stringWithFormat:@"ROLLHEX %@", hexOf(ctx, 700)]);
        updateStat(@"last roll: REAL ✓", UIColor.greenColor);
        dumpBodyInline(body, @"roll");
    } else {
        logLine([NSString stringWithFormat:@"NOROLL len=%lu", (unsigned long)body.length]);
        updateStat(@"last roll: scripted", [UIColor colorWithRed:1.0 green:0.6 blue:0.0 alpha:1.0]);
    }
}

static void logReq(NSURLRequest *req, NSData *body, BOOL fromStream) {
    if (!req) return;
    NSString *h = req.URL.host ?: @"";
    NSString *p = req.URL.path ?: @"";
    if (!isInterestingHost(h)) return;
    if (p.length > 80) p = [p substringToIndex:80];
    NSUInteger bl = body.length ?: req.HTTPBody.length;
    logLine([NSString stringWithFormat:@"REQ %@ %@%@ blen=%lu%@", req.HTTPMethod ?: @"?", h, p,
             (unsigned long)bl, fromStream ? @" (stream)" : @""]);
    if (body.length) {
        if (isActionPath(p)) {
            if (body.length > 200) {
                handleActionBody(body);
            } else {
                logLine([NSString stringWithFormat:@"REQHEX %@", hexOf(body, 240)]);
            }
        }
    }
}

static void logResp(NSURLRequest *req, NSURLResponse *resp, NSData *d, NSError *e) {
    NSString *h = req.URL.host ?: @"";
    NSString *p = req.URL.path ?: @"";
    if (!isInterestingHost(h)) return;
    if (p.length > 80) p = [p substringToIndex:80];
    NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
    logLine([NSString stringWithFormat:@"RESP %ld %@%@ len=%lu err=%ld", (long)code, h, p,
             (unsigned long)d.length, (long)(e ? e.code : 0)]);
    if (p.length && isActionPath(p)) {
        logLine([NSString stringWithFormat:@"HEX %@", hexOf(d, 200)]);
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

static IMP o_ch, o_del, o_plain, o_sess, o_url_ch, o_url, o_up_ch, o_up;

static NSURLRequest *captureReq(NSURLRequest *req, NSData **outBody, BOOL *outStream) {
    NSData *body = req.HTTPBody;
    BOOL st = NO;
    if (!body && req.HTTPBodyStream) {
        NSData *d = drainStream(req.HTTPBodyStream);
        if (d.length) {
            body = d;
            st = YES;
            NSMutableURLRequest *m = [req mutableCopy];
            m.HTTPBody = d;
            *outBody = body;
            *outStream = st;
            return m;
        }
    }
    *outBody = body;
    *outStream = st;
    return req;
}

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    NSData *body = nil; BOOL st = NO;
    NSURLRequest *r2 = captureReq(req, &body, &st);
    logReq(req, body, st);
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        logResp(r2, r, d, e);
        if (ch) ch(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, r2, wrap);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    NSData *body = nil; BOOL st = NO;
    NSURLRequest *r2 = captureReq(req, &body, &st);
    logReq(req, body, st);
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, r2, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    NSData *body = nil; BOOL st = NO;
    NSURLRequest *r2 = captureReq(req, &body, &st);
    logReq(req, body, st);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, r2);
}
static id h_up_ch(id self, SEL _cmd, NSURLRequest *req, NSData *data, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    logReq(req, data, NO);
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        logResp(req, r, d, e);
        if (ch) ch(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, void (^)(NSData *, NSURLResponse *, NSError *)))o_up_ch)(self, _cmd, req, data, wrap);
}
static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    logReq(req, data, NO);
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, req, data);
}
static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    id d = del ? [MMDlg wrap:del] : del;
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, d, q);
}
static id h_url_ch(id self, SEL _cmd, NSURL *url, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    return ((id (*)(id, SEL, NSURL *, void (^)(NSData *, NSURLResponse *, NSError *)))o_url_ch)(self, _cmd, url, ch);
}
static id h_url(id self, SEL _cmd, NSURL *url) {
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
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:completionHandler:), (IMP)h_up_ch, &o_up_ch);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:), (IMP)h_up, &o_up);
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
            logLine([NSString stringWithFormat:@"overlay retry %d (no scene)", gTries]);
            if (gTries++ < 120)
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ buildOverlay(); });
            return;
        }
        CGFloat H = UIScreen.mainScreen.bounds.size.height;
        gWin = [[MMWindow alloc] initWithWindowScene:sc];
        gWin.windowLevel = UIWindowLevelAlert + 102;
        gWin.backgroundColor = UIColor.clearColor;
        gWin.frame = CGRectMake(0, H - 174, 320, 88);
        gWin.rootViewController = [UIViewController new];
        gWin.hidden = NO;

        gLabel = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, 240, 44)];
        gLabel.text = @"NEXT ROLL: -";
        gLabel.textColor = UIColor.greenColor;
        gLabel.font = [UIFont boldSystemFontOfSize:20];
        gLabel.textAlignment = NSTextAlignmentCenter;
        gLabel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gLabel];

        gStat = [[UILabel alloc] initWithFrame:CGRectMake(0, 44, 320, 44)];
        gStat.text = @"last roll: -";
        gStat.textColor = [UIColor colorWithRed:1.0 green:0.6 blue:0.0 alpha:1.0];
        gStat.font = [UIFont boldSystemFontOfSize:16];
        gStat.textAlignment = NSTextAlignmentCenter;
        gStat.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gStat];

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
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld ===", (long)time(NULL)]);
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
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startScanLoop(); });
}
