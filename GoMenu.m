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
#import <sys/time.h>

static NSMutableString *gLog;
static NSFileHandle *gFH;
static time_t gT0;
static NSMutableArray *gRecent;

static void logInit(void) {
    gT0 = time(NULL);
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    [[NSFileManager defaultManager] removeItemAtPath:p error:nil];
    [[NSFileManager defaultManager] createFileAtPath:p contents:nil attributes:nil];
    gFH = [NSFileHandle fileHandleForWritingAtPath:p];
    gRecent = [NSMutableArray new];
}

static void logLine(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    double d = ((double)tv.tv_sec + (double)tv.tv_usec / 1000000.0) - (double)gT0;
    NSString *line = [NSString stringWithFormat:@"[%.2f] %@", d, s];
    [gLog appendFormat:@"%@\n", line];
    if (!gFH) return;
    NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    @synchronized (gFH) { [gFH writeData:data]; }
}

static UILabel *gLabel;
static UILabel *gStat;
static UIWindow *gWin;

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

static NSString *hexBytes(const void *buf, size_t n) {
    const uint8_t *b = (const uint8_t *)buf;
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

static void diffData(NSData *a, NSData *b, NSString *name, NSString *prevName) {
    const uint8_t *pa = a.bytes, *pb = b.bytes;
    NSUInteger n = MIN(a.length, b.length);
    int total = 0;
    NSMutableString *s = [NSMutableString string];
    for (NSUInteger i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            total++;
            if (total <= 100) [s appendFormat:@"%lu:%02x>%02x ", (unsigned long)i, pa[i], pb[i]];
        }
    }
    logLine([NSString stringWithFormat:@"CADIFF %@ vs %@ size=%lu/%lu total=%d %@",
             name, prevName, (unsigned long)a.length, (unsigned long)b.length, total, s]);
}

#pragma mark - .ca watcher (100 ms) + closest-size diff

static void startCaWatcher(void) {
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        int lastCount = -1;
        long long lastMtime = 0;
        while (1) {
            usleep(100000);
            @autoreleasepool {
                NSFileManager *fm = [NSFileManager defaultManager];
                NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
                NSArray *list = [fm contentsOfDirectoryAtPath:docs error:nil];
                int count = 0;
                long long newest = 0;
                NSString *newestName = nil;
                for (NSString *n in list) {
                    if (![n.pathExtension.lowercaseString isEqualToString:@"ca"]) continue;
                    count++;
                    NSString *full = [docs stringByAppendingPathComponent:n];
                    NSDictionary *at = [fm attributesOfItemAtPath:full error:nil];
                    NSDate *mt = at[NSFileModificationDate];
                    long long m = mt ? (long long)[mt timeIntervalSince1970] : 0;
                    if (m > newest) { newest = m; newestName = n; }
                }
                if (newestName && (count != lastCount || newest != lastMtime)) {
                    lastCount = count;
                    lastMtime = newest;
                    NSString *full = [docs stringByAppendingPathComponent:newestName];
                    NSData *d = [NSData dataWithContentsOfFile:full];
                    logLine([NSString stringWithFormat:@"CANEWFILE count=%d name=%@ size=%lu",
                             count, newestName, (unsigned long)d.length]);
                    if (d.length >= 64) {
                        logLine([NSString stringWithFormat:@"CAHEAD %@ %@", newestName, hexBytes(d.bytes, 64)]);
                    }
                    NSData *best = nil;
                    NSString *bestName = nil;
                    NSUInteger bestDelta = 3001;
                    for (NSDictionary *r in gRecent) {
                        NSData *d2 = r[@"data"];
                        long diff = (long)d2.length - (long)d.length;
                        if (diff < 0) diff = -diff;
                        if ((NSUInteger)diff < bestDelta) { bestDelta = (NSUInteger)diff; best = d2; bestName = r[@"name"]; }
                    }
                    if (best) {
                        diffData(best, d, newestName, bestName);
                    } else {
                        logLine([NSString stringWithFormat:@"CADIFF %@ no-match size=%lu", newestName, (unsigned long)d.length]);
                    }
                    [gRecent addObject:@{@"name": newestName, @"data": d}];
                    while (gRecent.count > 10) [gRecent removeObjectAtIndex:0];
                }
            }
        }
    });
}

#pragma mark - MARK scan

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
    for (NSInteger i = (NSInteger)cas.count - 1, k = 0; i >= 0 && k < 5; i--, k++) {
        NSDictionary *e = cas[i];
        logLine([NSString stringWithFormat:@"CANEW %@ size=%llu mtime=%lld",
                 e[@"name"], [e[@"size"] unsignedLongLongValue], [e[@"mtime"] longLongValue]]);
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

#pragma mark - network log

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
    logLine([NSString stringWithFormat:@"=== start %ld build=DIFF2 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ scanCaFiles(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startCaWatcher(); });
}
