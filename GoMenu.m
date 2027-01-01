#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <time.h>
#import <string.h>
#import <stdio.h>
#import <unistd.h>
#import <sys/time.h>
#import <Security/Security.h>

static NSMutableString *gLog;
static NSFileHandle *gFH;
static time_t gT0;
static NSMutableDictionary *gWatched;
static NSMutableSet *gSeenCa;
static NSMutableArray *gTable;
static int gCaCount, gRollCount;
static int gLastGo = -1;
static NSMutableArray *gCands;          // candidates from last scan
static NSString *gNextStr;
static unsigned long long gLockAddr = 0;
static volatile int gScanBusy = 0;
static int gSwap = 0;

static void logInit(void) {
    gT0 = time(NULL);
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *at = [fm attributesOfItemAtPath:p error:nil];
    unsigned long long sz = [at[NSFileSize] unsignedLongLongValue];
    if (sz > 4000000ULL) [fm removeItemAtPath:p error:nil];
    if (![fm fileExistsAtPath:p]) [fm createFileAtPath:p contents:nil attributes:nil];
    gFH = [NSFileHandle fileHandleForWritingAtPath:p];
    [gFH seekToEndOfFile];
    gWatched = [NSMutableDictionary new];
    gSeenCa = [NSMutableSet new];
    gTable = [NSMutableArray new];
    gCands = [NSMutableArray new];
    gRollCount = (int)[[NSUserDefaults standardUserDefaults] integerForKey:@"MMRollCount"];
    NSString *ts = [[NSUserDefaults standardUserDefaults] stringForKey:@"MMTable"];
    if (ts.length) {
        for (NSString *s in [ts componentsSeparatedByString:@"|"]) if (s.length) [gTable addObject:s];
    }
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

static void refreshPrediction(void) {
    NSString *next = @"?";
    if (gNextStr.length) next = gNextStr;
    else if (gRollCount < (int)gTable.count) next = gTable[gRollCount];
    updateLabel([NSString stringWithFormat:@"NEXT: %@  (#%d)", next, gRollCount + 1]);
    NSArray *c = nil;
    @synchronized (gCands) { c = [gCands copy]; }
    NSString *st = gLockAddr ? @"LOCKED" : (c.count ? @"unlocked" : @"-");
    updateStat([NSString stringWithFormat:@"learned: %lu ca: %d cands: %lu %@",
                (unsigned long)gTable.count, gCaCount, (unsigned long)c.count, st], UIColor.whiteColor);
}

#pragma mark - helpers

static NSString *shortPathOf(NSString *p) {
    if (p.length > 60) return [p substringToIndex:60];
    return p ?: @"";
}

static NSData *xorData(NSData *d, uint8_t k) {
    NSUInteger n = d.length;
    NSMutableData *o = [NSMutableData dataWithLength:n];
    const uint8_t *s = d.bytes;
    uint8_t *p = o.mutableBytes;
    for (NSUInteger i = 0; i < n; i++) p[i] = (uint8_t)(s[i] ^ k);
    return o;
}

#pragma mark - protobuf

static BOOL readVarint(const uint8_t *b, NSUInteger n, NSUInteger *i, uint64_t *out) {
    uint64_t v = 0; int shift = 0;
    while (*i < n) {
        uint8_t c = b[(*i)++];
        v |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80)) { *out = v; return YES; }
        shift += 7;
        if (shift > 63) break;
    }
    return NO;
}

static int detectKeyOff(NSData *raw, int *offOut) {
    const uint8_t *b = raw.bytes;
    NSUInteger n = raw.length;
    if (n < 45) return -1;
    for (int off = 3; off <= 6; off++) {
        for (int k = 0; k < 256; k++) {
            if ((b[off] ^ k) != 0x0a) continue;
            if ((b[off + 1] ^ k) != 0x20) continue;
            int ok = 1;
            for (int i = 0; i < 32; i++) {
                uint8_t c = b[off + 2 + i] ^ k;
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { ok = 0; break; }
            }
            if (ok) { *offOut = off; return k; }
        }
    }
    return -1;
}

static BOOL scanDice(const uint8_t *b, NSUInteger n, int depth, int *d1, int *d2) {
    if (depth > 10) return NO;
    NSUInteger i = 0;
    while (i < n) {
        uint64_t key = 0;
        if (!readVarint(b, n, &i, &key)) return NO;
        uint32_t f = (uint32_t)(key >> 3), wt = (uint32_t)(key & 7);
        if (f == 0) return NO;
        if (wt == 0) {
            uint64_t v = 0;
            if (!readVarint(b, n, &i, &v)) return NO;
        } else if (wt == 2) {
            uint64_t len = 0;
            if (!readVarint(b, n, &i, &len)) return NO;
            if (len > n || i + len > n) return NO;
            if (f == 152) {
                NSUInteger j = i, end = i + (NSUInteger)len;
                int vals[8]; int cnt = 0;
                while (j < end) {
                    uint64_t k2 = 0;
                    if (!readVarint(b, end, &j, &k2)) break;
                    uint32_t f2 = (uint32_t)(k2 >> 3), w2 = (uint32_t)(k2 & 7);
                    if (w2 == 0) {
                        uint64_t v2 = 0;
                        if (!readVarint(b, end, &j, &v2)) break;
                        if (f2 == 1 && cnt < 8) vals[cnt++] = (int)v2;
                    } else if (w2 == 2) {
                        uint64_t l2 = 0;
                        if (!readVarint(b, end, &j, &l2)) break;
                        j += (NSUInteger)l2;
                    } else if (w2 == 5) { j += 4; }
                    else if (w2 == 1) { j += 8; }
                    else break;
                }
                if (cnt >= 2) { *d1 = vals[0]; *d2 = vals[1]; return YES; }
            }
            if (scanDice(b + i, (NSUInteger)len, depth + 1, d1, d2)) return YES;
            i += (NSUInteger)len;
        } else if (wt == 5) {
            i += 4;
        } else if (wt == 1) {
            i += 8;
        } else {
            return NO;
        }
    }
    return NO;
}

#pragma mark - PseudoRandom object scan

static BOOL readMem(uint64_t addr, void *buf, size_t len) {
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len,
                                         (vm_address_t)buf, &out);
    return kr == KERN_SUCCESS && out == len;
}

static BOOL readCStr(uint64_t addr, char *buf, size_t max) {
    if (addr < 0x100000000ULL) return NO;
    if (!readMem(addr, buf, max - 1)) return NO;
    buf[max - 1] = 0;
    for (size_t i = 0; i < max; i++) {
        if (buf[i] == 0) return i > 0;
        if (buf[i] < 0x20 || buf[i] > 0x7e) return NO;
    }
    return NO;
}

static BOOL classIsPseudoRandom(uint64_t klass) {
    if (klass < 0x100000000ULL) return NO;
    char buf[128];
    const uint64_t offs[4] = {0x10, 0x08, 0x18, 0x20};
    for (int i = 0; i < 4; i++) {
        uint64_t nameptr = 0;
        if (!readMem(klass + offs[i], &nameptr, 8)) continue;
        if (readCStr(nameptr, buf, sizeof(buf))) {
            if (strstr(buf, "PseudoRandom") != NULL) return YES;
        }
    }
    return NO;
}

static void cmwcStep(uint32_t *Q, uint32_t *c, uint32_t *idx, uint32_t *out) {
    uint32_t i = (*idx + 1) & 15;
    uint64_t t = (uint64_t)Q[i] * 0x1d0a0f6eULL + (uint64_t)(*c);
    uint32_t cn = (uint32_t)(t >> 32);
    uint32_t x = (uint32_t)(t & 0xFFFFFFFFu) + cn;
    if (cn > x) { cn++; x++; }
    Q[i] = 0xFFFFFFFEu - x;
    *c = cn;
    *idx = i;
    *out = Q[i];
}

static void scanForPR(void) {
    if (gScanBusy) { logLine(@"PSRSCAN skipped busy"); return; }
    gScanBusy = 1;
    @try {
        NSMutableArray *found = [NSMutableArray array];
        vm_address_t addr = 0;
        unsigned long long scanned = 0;
        int hits = 0;
        while (1) {
            vm_size_t size = 0;
            vm_region_basic_info_data_64_t info;
            mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
            vm_address_t region = addr;
            vm_region_flavor_t flavor = VM_REGION_BASIC_INFO_64;
            mach_port_t object_name = MACH_PORT_NULL;
            kern_return_t kr = vm_region_64(mach_task_self(), &region, &size, flavor,
                                            (vm_region_info_t)&info, &count, &object_name);
            if (kr != KERN_SUCCESS) break;
            addr = region + size;
            if (!(info.protection & VM_PROT_READ)) continue;
            if (size < 0x40 || size > (vm_size_t)200 * 1024 * 1024) continue;
            if (scanned > 1200ULL * 1024 * 1024) break;
            vm_offset_t data = 0;
            mach_msg_type_number_t dsz = 0;
            if (vm_read(mach_task_self(), region, (vm_size_t)size, &data, &dsz) != KERN_SUCCESS) continue;
            scanned += size;
            const uint8_t *base = (const uint8_t *)data;
            for (size_t off = 0; off + 0x40 <= (size_t)dsz; off += 8) {
                uint64_t klass = 0, qptr = 0;
                memcpy(&klass, base + off, 8);
                if (klass < 0x100000000ULL) continue;
                memcpy(&qptr, base + off + 0x20, 8);
                if (qptr < 0x100000000ULL) continue;
                uint32_t arrlen = 0;
                if (!readMem(qptr + 0x18, &arrlen, 4)) continue;
                if (arrlen != 16) continue;
                uint32_t c = 0, idx = 0;
                memcpy(&c, base + off + 0x28, 4);
                memcpy(&idx, base + off + 0x2c, 4);
                if (idx > 15) continue;
                if (c == 0 || c > 0x1d0a0f70u) continue;
                if (!classIsPseudoRandom(klass)) continue;
                uint32_t Q[16];
                if (!readMem(qptr + 0x20, Q, sizeof(Q))) continue;
                int nz = 0;
                for (int z = 0; z < 16; z++) if (Q[z]) nz++;
                if (nz < 8) continue;
                uint32_t c2 = c, i2 = idx, o1 = 0, o2 = 0;
                cmwcStep(Q, &c2, &i2, &o1);
                cmwcStep(Q, &c2, &i2, &o2);
                int d1 = 1 + (int)(((uint64_t)o1 * 6) >> 32);
                int d2 = 1 + (int)(((uint64_t)o2 * 6) >> 32);
                unsigned long long a = (unsigned long long)(region + off);
                logLine([NSString stringWithFormat:@"PRCAND #%d addr=%llx q=%llx c=%u i=%u o1=%u o2=%u next=%d,%d rc=%d",
                         hits, a, qptr, c, idx, o1, o2, d1, d2, gRollCount]);
                NSMutableString *qs = [NSMutableString string];
                for (int z = 0; z < 16; z++) [qs appendFormat:@"%08x ", Q[z]];
                logLine([NSString stringWithFormat:@"PRQ #%d %@", hits, qs]);
                [found addObject:@{@"addr": @(a), @"a": @(d1), @"b": @(d2), @"rc": @(gRollCount)}];
                hits++;
                if (hits >= 24) break;
            }
            vm_deallocate(mach_task_self(), data, dsz);
            if (hits >= 24) break;
        }
        @synchronized (gCands) { gCands = found; }
        NSString *nstr = nil;
        if (gLockAddr) {
            for (NSDictionary *cd in found) {
                if ([cd[@"addr"] unsignedLongLongValue] == gLockAddr) {
                    int a = [cd[@"a"] intValue], b = [cd[@"b"] intValue];
                    nstr = [NSString stringWithFormat:@"%d,%d", gSwap ? b : a, gSwap ? a : b];
                    break;
                }
            }
            if (!nstr) logLine(@"PSR lock addr missing in new scan");
        }
        if (!nstr && found.count) {
            NSDictionary *cd = found.firstObject;
            nstr = [NSString stringWithFormat:@"%d,%d?", [cd[@"a"] intValue], [cd[@"b"] intValue]];
        }
        gNextStr = nstr;
        logLine([NSString stringWithFormat:@"PSRSCAN done scanned=%llu hits=%d lock=%llx next=%@",
                 scanned, hits, gLockAddr, nstr ?: @"?"]);
        refreshPrediction();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"PSRSCAN exc %@", e.reason]);
    }
    gScanBusy = 0;
}

#pragma mark - pref watcher

static void pollDefaults(void) {
    @try {
        NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
        for (NSString *k in d) {
            NSString *vs = [d[k] description];
            if (vs.length > 160) vs = [[vs substringToIndex:160] stringByAppendingString:@"…"];
            NSString *prev = gWatched[k];
            if (!prev || ![prev isEqualToString:vs]) {
                gWatched[k] = vs;
                logLine([NSString stringWithFormat:@"PREF %@ = %@", k, vs]);
            }
        }
        NSInteger cur = [[NSUserDefaults standardUserDefaults] integerForKey:@"Times_Go_Button_Pressed_In_Session"];
        if (gLastGo < 0) gLastGo = (int)cur;
        else if (cur > gLastGo) {
            gRollCount += (int)(cur - gLastGo);
            gLastGo = (int)cur;
            [[NSUserDefaults standardUserDefaults] setInteger:gRollCount forKey:@"MMRollCount"];
            [[NSUserDefaults standardUserDefaults] synchronize];
            logLine([NSString stringWithFormat:@"ROLLCOUNT %d", gRollCount]);
            refreshPrediction();
        } else if (cur < gLastGo) gLastGo = (int)cur;
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"PREF exc %@", e.reason]);
    }
}

#pragma mark - .ca watcher

static void pollCa(void) {
    @try {
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSArray *list = [fm contentsOfDirectoryAtPath:docs error:nil];
        NSMutableSet *now = [NSMutableSet set];
        for (NSString *n in list) {
            if (![n.pathExtension.lowercaseString isEqualToString:@"ca"]) continue;
            [now addObject:n];
            if ([gSeenCa containsObject:n]) continue;
            [gSeenCa addObject:n];
            NSString *full = [docs stringByAppendingPathComponent:n];
            NSDictionary *at = [fm attributesOfItemAtPath:full error:nil];
            unsigned long long sz = [at[NSFileSize] unsignedLongLongValue];
            logLine([NSString stringWithFormat:@"CANEW %@ size=%llu", n, sz]);
            NSData *d = [NSData dataWithContentsOfFile:full];
            if (!d.length) continue;
            int off = 5;
            int k = detectKeyOff(d, &off);
            if (k < 0) continue;
            NSData *dec = xorData(d, (uint8_t)k);
            int d1 = 0, d2 = 0;
            if (scanDice((const uint8_t *)dec.bytes + off, dec.length - (NSUInteger)off, 0, &d1, &d2)) {
                NSString *pair = [NSString stringWithFormat:@"%d,%d", d1, d2];
                logLine([NSString stringWithFormat:@"DICE %@ %@", n, pair]);

                // match against the candidates computed after the previous roll
                NSArray *cands = nil;
                @synchronized (gCands) { cands = [gCands copy]; }
                int mi = -1, mswap = 0;
                unsigned long long maddr = 0;
                for (NSUInteger ci = 0; ci < cands.count; ci++) {
                    NSDictionary *cd = cands[ci];
                    int ca1 = [cd[@"a"] intValue], cb1 = [cd[@"b"] intValue];
                    if (ca1 == d1 && cb1 == d2) { mi = (int)ci; maddr = [cd[@"addr"] unsignedLongLongValue]; break; }
                    if (ca1 == d2 && cb1 == d1 && mi < 0) { mi = (int)ci; mswap = 1; maddr = [cd[@"addr"] unsignedLongLongValue]; }
                }
                if (mi >= 0) {
                    logLine([NSString stringWithFormat:@"MATCH%s cand#%d addr=%llx",
                             mswap ? @"SWAP" : @"", mi, maddr]);
                    gLockAddr = maddr;
                    gSwap = mswap;
                } else {
                    logLine([NSString stringWithFormat:@"MATCH none cands=%lu", (unsigned long)cands.count]);
                }

                if (gRollCount >= 1) {
                    while ((int)gTable.count < gRollCount) [gTable addObject:@"?"];
                    gTable[gRollCount - 1] = pair;
                    [[NSUserDefaults standardUserDefaults] setObject:[gTable componentsJoinedByString:@"|"] forKey:@"MMTable"];
                    [[NSUserDefaults standardUserDefaults] synchronize];
                    logLine([NSString stringWithFormat:@"LEARN #%d = %@", gRollCount, pair]);
                }
                gNextStr = nil;
                refreshPrediction();
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                               dispatch_get_global_queue(0, 0), ^{ scanForPR(); });
            }
        }
        for (NSString *n in gSeenCa.allObjects) {
            if (![now containsObject:n]) {
                logLine([NSString stringWithFormat:@"CADEL %@", n]);
                [gSeenCa removeObject:n];
            }
        }
        gCaCount = (int)now.count;
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"CA exc %@", e.reason]);
    }
}

static void startWatcher(void) {
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        int tick = 0;
        while (1) {
            usleep(200000);
            @autoreleasepool {
                pollDefaults();
                pollCa();
                if ((tick % 10) == 0) refreshPrediction();
                tick++;
            }
        }
    });
}

#pragma mark - integrity hooks

static void hookCloudKit(void) {
    @try {
        Class ck = NSClassFromString(@"CKContainer");
        if (!ck) return;
        Method m = class_getClassMethod(ck, NSSelectorFromString(@"defaultContainer"));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^id(id self) { return nil; }));
        Method m2 = class_getClassMethod(ck, NSSelectorFromString(@"containerWithIdentifier:"));
        if (m2) method_setImplementation(m2, imp_implementationWithBlock(^id(id self, id ident) { return nil; }));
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
            if (ms) method_setImplementation(ms, imp_implementationWithBlock(^BOOL(id me) { return YES; }));
            Method mg = class_getInstanceMethod(dc, NSSelectorFromString(@"generateKeyWithCompletionHandler:"));
            if (mg) method_setImplementation(mg, imp_implementationWithBlock(^(id me, id h) {}));
            Method ma = class_getInstanceMethod(dc, NSSelectorFromString(@"attestKey:clientDataHash:completionHandler:"));
            if (ma) method_setImplementation(ma, imp_implementationWithBlock(^(id me, NSString *k, NSData *h, id c) {
                logLine(@"DCAppAttest attestKey STALLED");
            }));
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

#pragma mark - network (observer)

static BOOL isInterestingHost(NSString *h) {
    return [h containsString:@"withbuddies"] || [h containsString:@"tophat"];
}

static IMP o_ch, o_del, o_plain, o_sess, o_url_ch, o_url, o_up_ch, o_up;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    NSString *h = req.URL.host ?: @"";
    if (isInterestingHost(h))
        logLine([NSString stringWithFormat:@"REQ[ch] %@ %@%@", req.HTTPMethod ?: @"?", h, shortPathOf(req.URL.path)]);
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, req, ch);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, req, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    NSString *h = req.URL.host ?: @"";
    if (isInterestingHost(h))
        logLine([NSString stringWithFormat:@"REQ[plain] %@ %@%@", req.HTTPMethod ?: @"?", h, shortPathOf(req.URL.path)]);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, req);
}
static id h_up_ch(id self, SEL _cmd, NSURLRequest *req, NSData *data, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, void (^)(NSData *, NSURLResponse *, NSError *)))o_up_ch)(self, _cmd, req, data, ch);
}
static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, req, data);
}
static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, del, q);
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
    logLine(@"net hooks installed (observer)");
}

@interface MMBtn : NSObject
- (void)copyTapped:(id)s;
- (void)scanTapped:(id)s;
@end
@implementation MMBtn
- (void)copyTapped:(id)s {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSString *all = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    UIPasteboard.generalPasteboard.string = all ?: (gLog ?: @"");
    updateLabel([NSString stringWithFormat:@"COPIED %lu", (unsigned long)all.length]);
}
- (void)scanTapped:(id)s {
    logLine(@"USERSCAN tapped");
    updateLabel(@"SCANNING");
    gNextStr = nil;
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanForPR(); });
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
        gLabel.text = @"NEXT: ?";
        gLabel.textColor = UIColor.greenColor;
        gLabel.font = [UIFont boldSystemFontOfSize:20];
        gLabel.textAlignment = NSTextAlignmentCenter;
        gLabel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gLabel];

        gStat = [[UILabel alloc] initWithFrame:CGRectMake(0, 44, 320, 44)];
        gStat.text = @"watching";
        gStat.textColor = UIColor.whiteColor;
        gStat.font = [UIFont boldSystemFontOfSize:13];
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

        UIButton *s = [UIButton buttonWithType:UIButtonTypeSystem];
        s.frame = CGRectMake(0, 88, 140, 44);
        [s setTitle:@"SCAN" forState:UIControlStateNormal];
        [s setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        s.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        s.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [s addTarget:gBtn action:@selector(scanTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:s];

        logLine(@"overlay built");
        refreshPrediction();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE29 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
