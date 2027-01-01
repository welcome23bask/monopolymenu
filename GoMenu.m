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
static int gRollCount;
static int gLastGo = -1;
static volatile int gScanBusy = 0;
static BOOL gLoadedScan = NO;
static NSString *gInfo;
static int gNextA = 0, gNextB = 0;
static int gPredA = 0, gPredB = 0;
static uint64_t gRS = 0;
static long long gSt = 0;
static unsigned long long gSd = 0;
static long long gIt = 0;

static uint64_t gPRStr[8];
static int gPRStrCnt;
static uint64_t gCls[16];
static int gClsCnt;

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
    gRollCount = (int)[[NSUserDefaults standardUserDefaults] integerForKey:@"MMRollCount"];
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

static void refreshUI(void) {
    NSString *n = (gNextA > 0 && gNextB > 0) ?
        [NSString stringWithFormat:@"%d,%d", gNextA, gNextB] : @"?";
    updateLabel([NSString stringWithFormat:@"NEXT: %@  (#%d)", n, gRollCount + 1]);
    updateStat([NSString stringWithFormat:@"%@", gInfo ?: @"-"], UIColor.whiteColor);
}

static NSString *shortPathOf(NSString *p) {
    if (p.length > 60) return [p substringToIndex:60];
    return p ?: @"";
}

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

static BOOL predict(long long state, unsigned long long seed, long long iter, int *a, int *b) {
    if (state < 0 || state > 2000000) return NO;
    uint64_t eff = seed ^ (uint64_t)iter;
    uint32_t Q[16];
    uint32_t s = (uint32_t)(eff & 0xFFFFFFFFu);
    for (int k = 0; k < 16; k++) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; Q[k] = s; }
    Q[15] = (uint32_t)((eff >> 32) ^ (eff & 0xFFFFFFFFu));
    uint32_t c = 362436, idx = 15;
    for (long long k = 0; k < state; k++) cmwcStep(Q, &c, &idx);
    cmwcStep(Q, &c, &idx);
    uint32_t v1 = Q[idx];
    cmwcStep(Q, &c, &idx);
    uint32_t v2 = Q[idx];
    int d1 = 1 + (int)(((uint64_t)v1 * 6) >> 32);
    int d2 = 1 + (int)(((uint64_t)v2 * 6) >> 32);
    if (d1 < 1 || d1 > 6 || d2 < 1 || d2 > 6) return NO;
    *a = d1; *b = d2;
    return YES;
}

static long long findK(uint32_t *T, uint32_t tc, uint32_t ti, uint32_t cnt) {
    if (cnt > 600) return -1;
    uint64_t S = 18446744072600298928ULL;
    uint32_t Q[16];
    for (uint32_t k = 0; k < (1u << 20); k++) {
        uint64_t seed = S ^ (uint64_t)k;
        uint32_t s = (uint32_t)(seed & 0xFFFFFFFFu);
        for (int j = 0; j < 16; j++) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; Q[j] = s; }
        Q[15] = (uint32_t)((seed >> 32) ^ (seed & 0xFFFFFFFFu));
        uint32_t c = 362436, i = 15;
        for (uint32_t n = 0; n < cnt; n++) {
            i = (i + 1) & 15;
            uint64_t t = (uint64_t)Q[i] * 0x1d0a0f6eULL + c;
            c = (uint32_t)(t >> 32);
            uint32_t x = (uint32_t)t + c;
            if (c > x) { c++; x++; }
            Q[i] = 0xFFFFFFFEu - x;
        }
        if (c != tc || i != ti) continue;
        int ok = 1;
        for (int j = 0; j < 16; j++) if (Q[j] != T[j]) { ok = 0; break; }
        if (ok) return (long long)k;
    }
    return -1;
}

#pragma mark - scan

typedef void (*RegCB)(uint8_t *base, size_t len, uint64_t ra);
static uint64_t gU16[16];
static int gU16Cnt;
static unsigned long long gPassBytes;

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
        for (int j = 0; j < gU16Cnt; j++) if (gU16[j] == obj) dup = 1;
        if (dup || gU16Cnt >= 16) continue;
        gU16[gU16Cnt++] = obj;
    }
}

static uint64_t gBest = 0;
static long long gBestSt = -1;

static void cbRS(uint8_t *base, size_t len, uint64_t ra) {
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (v < 0x10000ULL) continue;
        for (int j = 0; j < gU16Cnt; j++) {
            if (v != gU16[j]) continue;
            uint64_t obj = ra + off - 0x10;
            long long st = 0, it = 0;
            unsigned long long sd = 0;
            if (!readMem(obj + 0x18, &st, 8)) continue;
            if (!readMem(obj + 0x20, &sd, 8)) continue;
            if (!readMem(obj + 0x28, &it, 8)) continue;
            if (st < 0 || st > 100000000LL) continue;
            if (sd == 0) continue;
            if (it < 0 || it > 1000000LL) continue;
            logLine([NSString stringWithFormat:@"RS obj=%llx state=%lld seed=%llu iter=%lld",
                     obj, st, sd, it]);
            if (st > gBestSt) { gBestSt = st; gBest = obj; gSt = st; gSd = sd; gIt = it; }
        }
    }
}

static void cbPRStr(uint8_t *base, size_t len, uint64_t ra) {
    const char *nd = "PseudoRandom";
    size_t nl = 12;
    for (size_t i = 0; i + nl < len; i++) {
        if (base[i] != 'P') continue;
        if (memcmp(base + i, nd, nl) != 0) continue;
        if (base[i + nl] != 0) continue;
        if (gPRStrCnt >= 8) continue;
        uint64_t a = ra + i;
        int dup = 0;
        for (int j = 0; j < gPRStrCnt; j++) if (gPRStr[j] == a) dup = 1;
        if (dup) continue;
        gPRStr[gPRStrCnt++] = a;
    }
}

static void cbCls(uint8_t *base, size_t len, uint64_t ra) {
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (v < 0x10000ULL) continue;
        for (int j = 0; j < gPRStrCnt; j++) {
            if (v != gPRStr[j]) continue;
            if (gClsCnt >= 16) continue;
            uint64_t cp = ra + off - 0x10;
            int dup = 0;
            for (int k = 0; k < gClsCnt; k++) if (gCls[k] == cp) dup = 1;
            if (dup) continue;
            gCls[gClsCnt++] = cp;
        }
    }
}

static void cbInst(uint8_t *base, size_t len, uint64_t ra) {
    int hits = 0;
    for (size_t off = 0; off + 0x40 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (v < 0x10000ULL) continue;
        int match = 0;
        for (int j = 0; j < gClsCnt; j++) if (v == gCls[j]) { match = 1; break; }
        if (!match) continue;
        if (hits >= 8) return;
        uint64_t oa = ra + off;
        uint64_t qptr = 0;
        uint32_t c = 0, i = 0, cnt = 0;
        if (!readMem(oa + 0x20, &qptr, 8)) continue;
        if (!readMem(oa + 0x28, &c, 4)) continue;
        if (!readMem(oa + 0x2c, &i, 4)) continue;
        if (!readMem(oa + 0x30, &cnt, 4)) continue;
        if (i > 15) continue;
        if (c == 0 || c > 0x1d0a0f70u) continue;
        if (qptr < 0x100000000ULL) continue;
        uint32_t qlen = 0;
        if (!readMem(qptr + 0x18, &qlen, 4) || qlen != 16) continue;
        uint32_t Q[16];
        if (!readMem(qptr + 0x20, Q, sizeof(Q))) continue;
        hits++;
        NSMutableString *s = [NSMutableString string];
        for (int k = 0; k < 16; k++) [s appendFormat:@"%08x ", Q[k]];
        logLine([NSString stringWithFormat:@"PRINST addr=%llx c=%u i=%u cnt=%u Q=%s",
                 oa, c, i, cnt, s.UTF8String]);
        if (gBestSt >= 0 && (long long)cnt >= gBestSt - 4 && cnt <= 600) {
            long long k = findK(Q, c, i, cnt);
            logLine([NSString stringWithFormat:@"PRK addr=%llx cnt=%u k=%lld", oa, cnt, k]);
        }
    }
}

static void scanRS(void) {
    if (gScanBusy) { logLine(@"SCAN skipped busy"); return; }
    gScanBusy = 1;
    @try {
        gU16Cnt = 0; gBest = 0; gBestSt = -1;
        gInfo = @"scan";
        refreshUI();
        walkRegions(cbU16, NO);
        walkRegions(cbRS, NO);
        logLine([NSString stringWithFormat:@"RSSCAN best=%llx st=%lld", gBest, gBestSt]);
        if (gBest) {
            int a = 0, b = 0;
            if (predict(gSt, gSd, gIt, &a, &b)) {
                gNextA = a; gNextB = b; gPredA = a; gPredB = b;
                logLine([NSString stringWithFormat:@"PREDICT %d,%d (st=%lld seed=%llu iter=%lld)",
                         a, b, gSt, gSd, gIt]);
            }
            gRS = gBest;
            gInfo = [NSString stringWithFormat:@"st%lld it%lld", gSt, gIt];
        } else {
            gInfo = @"noRS";
        }
        refreshUI();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"SCAN exc %@", e.reason]);
    }
    gScanBusy = 0;
}

static void rereadRS(void) {
    @try {
        if (!gRS) { scanRS(); return; }
        long long st = 0, it = 0;
        unsigned long long sd = 0;
        if (!readMem(gRS + 0x18, &st, 8) || !readMem(gRS + 0x20, &sd, 8) || !readMem(gRS + 0x28, &it, 8)) {
            logLine(@"RS read fail -> rescan");
            gRS = 0; scanRS(); return;
        }
        if (st < 0 || st > 100000000LL || sd == 0 || it < 0 || it > 1000000LL) {
            logLine(@"RS invalid -> rescan");
            gRS = 0; scanRS(); return;
        }
        gSt = st; gSd = sd; gIt = it;
        int a = 0, b = 0;
        if (predict(st, sd, it, &a, &b)) {
            gNextA = a; gNextB = b; gPredA = a; gPredB = b;
            logLine([NSString stringWithFormat:@"PREDICT %d,%d (st=%lld seed=%llu iter=%lld)",
                     a, b, st, sd, it]);
            gInfo = [NSString stringWithFormat:@"st%lld it%lld", st, it];
        }
        refreshUI();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"RS exc %@", e.reason]);
    }
}

static void findPRClasses(void) {
    if (gClsCnt) return;
    gPRStrCnt = 0; gClsCnt = 0;
    walkRegions(cbPRStr, NO);
    walkRegions(cbCls, NO);
    logLine([NSString stringWithFormat:@"CLSSCAN strs=%d cls=%d", gPRStrCnt, gClsCnt]);
}

static void grabPR(void) {
    if (!gClsCnt) findPRClasses();
    if (!gClsCnt) return;
    walkRegions(cbInst, YES);
    logLine(@"INSTSCAN done");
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
            logLine([NSString stringWithFormat:@"ROLLCOUNT %d", gRollCount]);
            refreshUI();
        } else if (cur < gLastGo) gLastGo = (int)cur;
        if (!gLoadedScan && [[d[@"Is_Game_Fully_Loaded"] description] isEqualToString:@"1"]) {
            gLoadedScan = YES;
            logLine(@"LOADED -> scan");
            dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanRS(); });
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
        static NSMutableSet *seen;
        if (!seen) seen = [NSMutableSet new];
        for (NSString *n in list) {
            if (![n.pathExtension.lowercaseString isEqualToString:@"ca"]) continue;
            if ([seen containsObject:n]) continue;
            [seen addObject:n];
            NSString *full = [docs stringByAppendingPathComponent:n];
            NSData *d = [NSData dataWithContentsOfFile:full];
            if (!d.length) continue;
            const uint8_t *b = d.bytes;
            NSUInteger dn = d.length;
            if (dn < 45) continue;
            int off = -1; int k = -1;
            for (int o = 3; o <= 6 && k < 0; o++) {
                for (int kk = 0; kk < 256; kk++) {
                    if ((b[o] ^ kk) != 0x0a) continue;
                    if ((b[o+1] ^ kk) != 0x20) continue;
                    int ok = 1;
                    for (int i = 0; i < 32; i++) {
                        uint8_t ch = b[o+2+i] ^ kk;
                        if (!((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f'))) { ok = 0; break; }
                    }
                    if (ok) { off = o; k = kk; break; }
                }
            }
            if (k < 0) continue;
            NSMutableData *dec = [NSMutableData dataWithLength:dn];
            uint8_t *p = dec.mutableBytes;
            for (NSUInteger i = 0; i < dn; i++) p[i] = (uint8_t)(b[i] ^ k);
            int d1 = 0, d2 = 0;
            if (scanDice((const uint8_t *)dec.bytes + off, dn - (NSUInteger)off, 0, &d1, &d2)) {
                logLine([NSString stringWithFormat:@"DICE %@ %d,%d", n, d1, d2]);
                logLine([NSString stringWithFormat:@"CHK pred=%d,%d real=%d,%d %@",
                         gPredA, gPredB, d1, d2,
                         (gPredA == d1 && gPredB == d2) ? @"MATCH" : @"MISS"]);
                dispatch_async(dispatch_get_global_queue(0, 0), ^{
                    grabPR();
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                                   dispatch_get_global_queue(0, 0), ^{ rereadRS(); });
                });
            }
        }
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
                if ((tick % 10) == 0) refreshUI();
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
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanRS(); });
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
        refreshUI();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE53 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
