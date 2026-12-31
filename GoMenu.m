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
static time_t gT0;

static void logInit(void) {
    gT0 = time(NULL);
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    [[NSFileManager defaultManager] removeItemAtPath:p error:nil];
    [[NSFileManager defaultManager] createFileAtPath:p contents:nil attributes:nil];
    gFH = [NSFileHandle fileHandleForWritingAtPath:p];
}

static void logLine(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    NSString *line = [NSString stringWithFormat:@"[%ld] %@", (long)(time(NULL) - gT0), s];
    [gLog appendFormat:@"%@\n", line];
    if (!gFH) return;
    NSData *d = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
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

static NSString *stringsOf(NSData *d, NSUInteger maxLen) {
    if (!d.length) return @"";
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length < maxLen ? d.length : maxLen;
    NSMutableString *s = [NSMutableString string];
    NSUInteger i = 0;
    while (i < n) {
        if (b[i] >= 0x20 && b[i] < 0x7f) {
            NSUInteger st = i;
            while (i < n && b[i] >= 0x20 && b[i] < 0x7f) i++;
            if (i - st >= 4) {
                NSString *t = [[NSString alloc] initWithBytes:b + st length:(i - st) encoding:NSUTF8StringEncoding];
                if (t) [s appendFormat:@"%lx:%@ | ", (unsigned long)st, t];
            }
        } else i++;
    }
    return s;
}

#pragma mark - .ca file scan (v3: structure dump)

static NSString *caHex(const uint8_t *p, NSUInteger n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (NSUInteger i = 0; i < n; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

static uint64_t caVarint(const uint8_t *p, NSUInteger len, NSUInteger *pos) {
    uint64_t v = 0; int shift = 0;
    while (*pos < len && shift <= 63) {
        uint8_t b = p[*pos];
        (*pos)++;
        v |= ((uint64_t)(b & 0x7f)) << shift;
        if ((b & 0x80) == 0) break;
        shift += 7;
    }
    return v;
}

static BOOL caPrintable(const uint8_t *p, NSUInteger n) {
    if (n < 2) return NO;
    for (NSUInteger i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (!((c >= 0x20 && c <= 0x7e) || c == 0x0a || c == 0x0d || c == 0x09)) return NO;
    }
    return YES;
}

static void caWalk(const uint8_t *p, NSUInteger len, int depth, NSString *path,
                   NSMutableArray *out, NSUInteger *budget) {
    NSUInteger pos = 0;
    while (pos < len && *budget > 0) {
        NSUInteger start = pos;
        uint64_t key = caVarint(p, len, &pos);
        if (key == 0 || pos > len) {
            [out addObject:[NSString stringWithFormat:@"%@ BADKEY at %lu", path, (unsigned long)start]];
            break;
        }
        uint32_t field = (uint32_t)(key >> 3);
        uint32_t wt = (uint32_t)(key & 7);
        if (field == 0 || field > 200000) {
            [out addObject:[NSString stringWithFormat:@"%@ BADFIELD %u at %lu", path, field, (unsigned long)start]];
            break;
        }
        if (wt == 0) {
            uint64_t v = caVarint(p, len, &pos);
            [out addObject:[NSString stringWithFormat:@"%@ f%u varint=%llu", path, field, v]];
        } else if (wt == 1) {
            if (pos + 8 > len) { [out addObject:[NSString stringWithFormat:@"%@ f%u fixed64 TRUNC", path, field]]; break; }
            uint64_t v = 0; memcpy(&v, p + pos, 8);
            [out addObject:[NSString stringWithFormat:@"%@ f%u fixed64=%llu", path, field, v]];
            pos += 8;
        } else if (wt == 2) {
            uint64_t L = caVarint(p, len, &pos);
            if (L > (uint64_t)(len - pos)) {
                [out addObject:[NSString stringWithFormat:@"%@ f%u len=%llu OVERRUN", path, field, L]];
                break;
            }
            NSUInteger n = (NSUInteger)L;
            if (n >= 2 && caPrintable(p + pos, n)) {
                NSString *t = [[NSString alloc] initWithBytes:p + pos length:n encoding:NSUTF8StringEncoding];
                [out addObject:[NSString stringWithFormat:@"%@ f%u str(%lu)=\"%@\"", path, field, (unsigned long)n, t ?: @"?"]];
            } else if (depth < 5 && n >= 2) {
                [out addObject:[NSString stringWithFormat:@"%@ f%u msg(%lu)", path, field, (unsigned long)n]];
                caWalk(p + pos, n, depth + 1, [NSString stringWithFormat:@"%@.f%u", path, field], out, budget);
            } else {
                [out addObject:[NSString stringWithFormat:@"%@ f%u bin(%lu)=%@", path, field, (unsigned long)n, caHex(p + pos, MIN(n, (NSUInteger)48))]];
            }
            pos += n;
        } else if (wt == 5) {
            if (pos + 4 > len) { [out addObject:[NSString stringWithFormat:@"%@ f%u fixed32 TRUNC", path, field]]; break; }
            uint32_t v = 0; memcpy(&v, p + pos, 4);
            [out addObject:[NSString stringWithFormat:@"%@ f%u fixed32=%u", path, field, v]];
            pos += 4;
        } else {
            [out addObject:[NSString stringWithFormat:@"%@ f%u wt%u UNSUPPORTED at %lu", path, field, wt, (unsigned long)start]];
            break;
        }
        (*budget)--;
    }
    if (pos < len) {
        [out addObject:[NSString stringWithFormat:@"%@ STOP pos=%lu/%lu", path, (unsigned long)pos, (unsigned long)len]];
    }
}

static void scanCaFiles(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSMutableArray *cas = [NSMutableArray array];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:docs];
    NSString *rel = nil;
    while ((rel = [en nextObject])) {
        if (![rel.pathExtension.lowercaseString isEqualToString:@"ca"]) continue;
        NSString *full = [docs stringByAppendingPathComponent:rel];
        NSDictionary *at = [fm attributesOfItemAtPath:full error:nil];
        unsigned long long sz = [at[NSFileSize] unsignedLongLongValue];
        NSDate *mt = at[NSFileModificationDate];
        [cas addObject:@{@"path": full,
                         @"name": rel.lastPathComponent,
                         @"size": @(sz),
                         @"mtime": @(mt ? (long long)[mt timeIntervalSince1970] : 0)}];
    }
    [cas sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"mtime"] compare:b[@"mtime"]];
    }];
    logLine([NSString stringWithFormat:@"CA count=%lu", (unsigned long)cas.count]);
    if (cas.count > 0 && cas.count <= 120) {
        for (NSDictionary *e in cas) {
            logLine([NSString stringWithFormat:@"CALIST %@ size=%llu mtime=%lld",
                     e[@"name"], [e[@"size"] unsignedLongLongValue], [e[@"mtime"] longLongValue]]);
        }
    }
    for (NSInteger i = (NSInteger)cas.count - 1, k = 0; i >= 0 && k < 5; i--, k++) {
        NSDictionary *e = cas[i];
        logLine([NSString stringWithFormat:@"CANEW %@ size=%llu mtime=%lld",
                 e[@"name"], [e[@"size"] unsignedLongLongValue], [e[@"mtime"] longLongValue]]);
    }
    for (NSInteger i = (NSInteger)cas.count - 1, k = 0; i >= 0 && k < 2; i--, k++) {
        NSDictionary *e = cas[i];
        NSData *d = [NSData dataWithContentsOfFile:e[@"path"]];
        if (!d.length) { logLine([NSString stringWithFormat:@"CADUMP %@ EMPTY", e[@"name"]]); continue; }
        const uint8_t *p = d.bytes;
        NSUInteger n = d.length;
        logLine([NSString stringWithFormat:@"CAHEAD %@ len=%lu %@",
                 e[@"name"], (unsigned long)n, caHex(p, MIN(n, (NSUInteger)96))]);
        logLine([NSString stringWithFormat:@"CATAIL %@ %@",
                 e[@"name"], caHex(p + (n > 48 ? n - 48 : 0), MIN(n, (NSUInteger)48))]);
        NSMutableArray *out = [NSMutableArray array];
        NSUInteger budget = 140;
        caWalk(p, n, 0, @"r", out, &budget);
        for (NSString *ln in out) logLine([NSString stringWithFormat:@"CAPB %@ %@", e[@"name"], ln]);
        logLine([NSString stringWithFormat:@"CAPBEND %@ lines=%lu", e[@"name"], (unsigned long)out.count]);
        NSMutableString *runs = [NSMutableString string];
        NSUInteger j = 0, nr = 0;
        while (j < n && nr < 20) {
            if (p[j] >= 0x20 && p[j] <= 0x7e) {
                NSUInteger s2 = j;
                while (j < n && p[j] >= 0x20 && p[j] <= 0x7e) j++;
                if (j - s2 >= 6) {
                    NSString *t = [[NSString alloc] initWithBytes:p + s2 length:(j - s2) encoding:NSUTF8StringEncoding];
                    if (t) { [runs appendFormat:@"[%lu+%lu]%@ | ", (unsigned long)s2, (unsigned long)(j - s2), t]; nr++; }
                }
            } else j++;
        }
        logLine([NSString stringWithFormat:@"CASTR %@ %@", e[@"name"], runs]);
    }
    logLine(@"CA dump done");
    updateStat([NSString stringWithFormat:@"ca: %lu", (unsigned long)cas.count], UIColor.whiteColor);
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

static void handleActionBody(NSData *body) {
    logActionNames(body);
    NSData *needle = [@"RollClientActionV2" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange r = [body rangeOfData:needle options:0 range:NSMakeRange(0, body.length)];
    if (r.location != NSNotFound) {
        logLine([NSString stringWithFormat:@"ROLLFOUND off=%lu len=%lu", (unsigned long)r.location, (unsigned long)body.length]);
        updateStat(@"last roll: REAL ✓", UIColor.greenColor);
    } else {
        logLine([NSString stringWithFormat:@"NOROLL len=%lu", (unsigned long)body.length]);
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
    if (body.length && isActionPath(p) && body.length > 200) {
        handleActionBody(body);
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
- (void)markTapped:(id)s;
@end
@implementation MMBtn
- (void)copyTapped:(id)s {
    UIPasteboard.generalPasteboard.string = gLog ?: @"";
    updateLabel(@"COPIED");
}
- (void)markTapped:(id)s {
    logLine(@"USERMARK tapped");
    updateLabel(@"MARKED");
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanCaFiles(); });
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
        gWin.frame = CGRectMake(0, H - 258, 320, 132);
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
        gStat.text = @"ca: ?";
        gStat.textColor = UIColor.whiteColor;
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

        UIButton *m = [UIButton buttonWithType:UIButtonTypeSystem];
        m.frame = CGRectMake(0, 88, 120, 44);
        [m setTitle:@"MARK" forState:UIControlStateNormal];
        [m setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        m.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        m.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [m addTarget:gBtn action:@selector(markTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:m];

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
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ scanCaFiles(); });
}
