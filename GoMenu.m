#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <time.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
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
static NSString *gScanInfo;
static volatile int gScanBusy = 0;
static BOOL gLoadedScan = NO;

static uint64_t gRSObj = 0;
static long long gRSState = 0;
static unsigned long long gRSSeed = 0;
static long long gRSIter = 0;
static int gNextA = 0, gNextB = 0;
static int gPredA = 0, gPredB = 0;

static uint64_t gUBase = 0;
static uint32_t gConstC = 362436, gConstI = 15;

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
    NSString *next = (gNextA > 0 && gNextB > 0) ?
        [NSString stringWithFormat:@"%d,%d", gNextA, gNextB] : @"?";
    updateLabel([NSString stringWithFormat:@"NEXT: %@  (#%d)", next, gRollCount + 1]);
    updateStat([NSString stringWithFormat:@"st:%lld c:%u i:%u %@",
                gRSState, gConstC, gConstI, gScanInfo ?: @"-"], UIColor.whiteColor);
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

#pragma mark - memory helpers

static BOOL readMem(uint64_t addr, void *buf, size_t len) {
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len,
                                         (vm_address_t)buf, &out);
    return kr == KERN_SUCCESS && out == len;
}

static NSString *hexOf(const uint8_t *b, size_t n) {
    NSMutableString *h = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [h appendFormat:@"%02x", b[i]];
    return h;
}

static BOOL classNameOf(uint64_t klass, char *out, size_t n) {
    if (klass < 0x100000000ULL) return NO;
    uint64_t np = 0;
    if (!readMem(klass + 0x10, &np, 8)) return NO;
    if (np < 0x100000000ULL) return NO;
    if (!readMem(np, out, n - 1)) return NO;
    out[n - 1] = 0;
    return out[0] != 0;
}

#pragma mark - ctor constant

static void readCtorConst(void) {
    @try {
        void *sym = dlsym(RTLD_DEFAULT, "il2cpp_init");
        if (!sym) sym = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
        if (!sym) sym = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
        if (!sym) sym = dlsym(RTLD_DEFAULT, "il2cpp_class_from_name");
        if (!sym) { logLine(@"NO il2cpp sym"); return; }
        Dl_info di;
        if (!dladdr(sym, &di) || !di.dli_fbase) { logLine(@"dladdr fail"); return; }
        gUBase = (uint64_t)di.dli_fbase;
        logLine([NSString stringWithFormat:@"BASE %llx", gUBase]);
        uint8_t code[16];
        if (readMem(gUBase + 0x2679110ULL, code, 16))
            logLine([NSString stringWithFormat:@"CMWCCODE %@", hexOf(code, 16)]);
        else
            logLine(@"CMWCCODE read fail");
        uint32_t cv[2] = {0, 0};
        if (readMem(gUBase + 0x6451620ULL, cv, 8)) {
            gConstC = cv[0];
            gConstI = cv[1];
            logLine([NSString stringWithFormat:@"CONST c=%u i=%u", gConstC, gConstI]);
        } else {
            logLine(@"CONST read fail");
        }
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"CONST exc %@", e.reason]);
    }
}

#pragma mark - CMWC

static void cmwcStep(uint32_t *Q, uint32_t *c, uint32_t *idx) {
    uint32_t i = (*idx + 1) & 15;
    uint64_t t = (uint64_t)Q[i] * 0x1d0a0f6eULL + (uint64_t)(*c);
    uint32_t cn = (uint32_t)(t >> 32);
    uint32_t x = (uint32_t)(t & 0xFFFFFFFFu) + cn;
    if (cn > x) { cn++; x++; }
    Q[i] = 0xFFFFFFFEu - x;
    *c = cn;
    *idx = i;
}

static void runStream(uint64_t seed, uint32_t c0, uint32_t i0, uint32_t *out, int n) {
    uint32_t Q[16];
    memset(Q, 0, sizeof(Q));
    uint32_t s = (uint32_t)(seed & 0xFFFFFFFFu);
    for (int i = 0; i < 16; i++) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        Q[i] = s;
    }
    uint32_t hi = (uint32_t)(seed >> 32), lo = (uint32_t)(seed & 0xFFFFFFFFu);
    Q[15] = hi ^ lo;
    uint32_t c = c0, idx = i0;
    for (int i = 0; i < n; i++) {
        cmwcStep(Q, &c, &idx);
        out[i] = Q[idx];
    }
}

static void logSims(void) {
    uint64_t eff = gRSSeed ^ (uint64_t)gRSIter;
    long long st = gRSState;
    logLine([NSString stringWithFormat:@"RS obj=%llx state=%lld seed=%llu iter=%lld eff=%llu c=%u i=%u",
             gRSObj, st, gRSSeed, gRSIter, eff, gConstC, gConstI]);
    if (st < 0 || st > 2000000) { logLine(@"SIM state out of range"); return; }
    int n = (int)st + 6;
    uint32_t *vals = malloc(sizeof(uint32_t) * n);
    if (!vals) return;
    runStream(eff, gConstC, gConstI, vals, n);
    int d1 = 1 + (int)(((uint64_t)vals[st] * 6) >> 32);
    int d2 = 1 + (int)(((uint64_t)vals[st + 1] * 6) >> 32);
    NSMutableString *sv = [NSMutableString string];
    for (int k = (int)st - 2; k <= (int)st + 5; k++)
        if (k >= 0 && k < n) [sv appendFormat:@"%08x ", vals[k]];
    logLine([NSString stringWithFormat:@"SIM st=%lld dice=%d,%d vals=%s", st, d1, d2, sv.UTF8String]);
    gNextA = d1; gNextB = d2; gPredA = d1; gPredB = d2;
    free(vals);
    refreshPrediction();
}

static BOOL readRS(void) {
    if (!gRSObj) return NO;
    long long st = 0, it = 0;
    unsigned long long sd = 0;
    if (!readMem(gRSObj + 0x18, &st, 8)) return NO;
    if (!readMem(gRSObj + 0x20, &sd, 8)) return NO;
    if (!readMem(gRSObj + 0x28, &it, 8)) return NO;
    if (st < 0 || st > 100000000LL) return NO;
    if (sd == 0) return NO;
    if (it < 0 || it > 1000000LL) return NO;
    gRSState = st; gRSSeed = sd; gRSIter = it;
    return YES;
}

#pragma mark - memory scan

static uint64_t gU16Objs[16];
static int gU16Cnt;
static uint64_t gRSObjs[32];
static int gRSObjCnt;
static unsigned long long gPassBytes;

typedef void (*RegCB)(uint8_t *base, size_t len, uint64_t ra);

static void walkRegions(RegCB cb, BOOL writableOnly) {
    vm_address_t addr = 0;
    unsigned long long scanned = 0;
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
        if (writableOnly && !(info.protection & VM_PROT_WRITE)) continue;
        if (size < 0x1000) continue;
        if (size > (vm_size_t)400 * 1024 * 1024) continue;
        if (scanned > 2500ULL * 1024 * 1024) break;
        vm_offset_t data = 0;
        mach_msg_type_number_t dsz = 0;
        if (vm_read(mach_task_self(), region, (vm_size_t)size, &data, &dsz) != KERN_SUCCESS) continue;
        scanned += dsz;
        cb((uint8_t *)data, (size_t)dsz, (uint64_t)region);
        vm_deallocate(mach_task_self(), data, dsz);
    }
    gPassBytes = scanned;
}

static void cbU16(uint8_t *base, size_t len, uint64_t ra) {
    static const uint8_t pat[18] = {'D',0,'I',0,'C',0,'E',0,'_',0,'R',0,'O',0,'L',0,'L',0};
    for (size_t i = 0; i + 24 < len; i++) {
        if (base[i] != 'D' || base[i + 1] != 0) continue;
        if (memcmp(base + i, pat, 18) != 0) continue;
        uint64_t hit = ra + i;
        uint64_t obj = hit - 0x14;
        int32_t ln = 0;
        if (!(readMem(obj + 0x10, &ln, 4) && ln == 9)) {
            uint64_t alt = hit - 0x10;
            if (readMem(alt + 0x10, &ln, 4) && ln == 9) obj = alt;
            else continue;
        }
        int dup = 0;
        for (int j = 0; j < gU16Cnt; j++) if (gU16Objs[j] == obj) dup = 1;
        if (dup) continue;
        if (gU16Cnt >= 16) continue;
        gU16Objs[gU16Cnt++] = obj;
    }
}

static void cbRef(uint8_t *base, size_t len, uint64_t ra) {
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (v < 0x10000ULL) continue;
        for (int j = 0; j < gU16Cnt; j++) {
            if (v != gU16Objs[j]) continue;
            if (gRSObjCnt >= 32) continue;
            uint64_t loc = ra + off;
            int dup = 0;
            for (int k = 0; k < gRSObjCnt; k++) if (gRSObjs[k] == loc) dup = 1;
            if (dup) continue;
            gRSObjs[gRSObjCnt++] = loc;
            uint64_t obj = loc - 0x10;
            uint64_t klass = 0;
            long long st = 0, it = 0;
            unsigned long long sd = 0;
            if (!readMem(obj, &klass, 8)) continue;
            char cn[64]; cn[0] = 0;
            classNameOf(klass, cn, sizeof(cn));
            if (!readMem(obj + 0x18, &st, 8)) st = -1;
            if (!readMem(obj + 0x20, &sd, 8)) sd = 0;
            if (!readMem(obj + 0x28, &it, 8)) it = -1;
            logLine([NSString stringWithFormat:@"RS obj=%llx cls=%s state=%lld seed=%llu iter=%lld",
                     obj, cn, st, sd, it]);
            if (gRSObj == 0 && st >= 0 && st < 100000000LL && sd != 0 && it >= 0 && it < 1000000LL) {
                gRSObj = obj;
            }
        }
    }
}

static void scanForPR(void) {
    if (gScanBusy) { logLine(@"SCAN skipped busy"); return; }
    gScanBusy = 1;
    @try {
        gU16Cnt = 0; gRSObjCnt = 0; gRSObj = 0;
        gScanInfo = @"scan";
        refreshPrediction();
        walkRegions(cbU16, NO);
        logLine([NSString stringWithFormat:@"U16PASS bytes=%llu objs=%d", gPassBytes, gU16Cnt]);
        walkRegions(cbRef, NO);
        logLine([NSString stringWithFormat:@"REFPASS bytes=%llu objs=%d", gPassBytes, gRSObjCnt]);
        if (readRS()) {
            logSims();
            gScanInfo = @"ok";
        } else {
            gScanInfo = @"noRS";
            logLine(@"NO RandomState found");
        }
        refreshPrediction();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"SCAN exc %@", e.reason]);
    }
    gScanBusy = 0;
}

static void refreshRS(void) {
    @try {
        if (!gRSObj) { scanForPR(); return; }
        if (!readRS()) { logLine(@"RS read fail -> rescan"); gRSObj = 0; scanForPR(); return; }
        logSims();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"RS exc %@", e.reason]);
    }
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
        if (!gLoadedScan && [[d[@"Is_Game_Fully_Loaded"] description] isEqualToString:@"1"]) {
            gLoadedScan = YES;
            logLine(@"LOADED -> scan scheduled");
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                           dispatch_get_global_queue(0, 0), ^{ scanForPR(); });
        }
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
                logLine([NSString stringWithFormat:@"CHK pred=%d,%d real=%d,%d %@",
                         gPredA, gPredB, d1, d2,
                         (gPredA == d1 && gPredB == d2) ? @"MATCH" : @"MISS"]);
                if (gRollCount >= 1) {
                    while ((int)gTable.count < gRollCount) [gTable addObject:@"?"];
                    gTable[gRollCount - 1] = pair;
                    [[NSUserDefaults standardUserDefaults] setObject:[gTable componentsJoinedByString:@"|"] forKey:@"MMTable"];
                    [[NSUserDefaults standardUserDefaults] synchronize];
                    logLine([NSString stringWithFormat:@"LEARN #%d = %@", gRollCount, pair]);
                }
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                               dispatch_get_global_queue(0, 0), ^{ refreshRS(); });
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
    gRSObj = 0;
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
        gStat.font = [UIFont boldSystemFontOfSize:12];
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
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE34 ===", (long)time(NULL)]);
    readCtorConst();
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
