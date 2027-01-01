#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <time.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <unistd.h>
#import <sys/time.h>
#import <sys/utsname.h>
#import <Security/Security.h>

static NSMutableString *gLog;
static NSFileHandle *gFH;
static time_t gT0;
static NSMutableDictionary *gWatched;
static int gRollCount;
static int gLastGo = -1;
static BOOL gLoadedScan = NO;
static NSString *gInfo;

static int gDiagPass = 0, gDiagFail = 0, gDiagWarn = 0, gDiagSkip = 0, gDiagUnk = 0;

static uint64_t gUFBase = 0;
static uint64_t gOrig188 = 0, gOrig198 = 0;
static volatile int gHooked = 0;
static volatile int gHookCalls188 = 0, gHookCalls198 = 0;

static char gQ[8][512];
static volatile int gQH = 0, gQT = 0;

static uint64_t gBestRS = 0;
static long long gRSState = 0;
static unsigned long long gRSSeed = 18446744072600298928ULL;
static long long gRSIter = 1;
static int gNextA = 0, gNextB = 0;

static uint64_t gSeenSelf[16]; static int gSeenN = 0;
static uint64_t gSeedRing[16]; static int gSeedRingN = 0;
static long long gLastCapMs = 0;

static uint64_t gHeapAddr = 0; static size_t gHeapSize = 0;
static uint64_t gRSPoolAddr = 0; static size_t gRSPoolSize = 0;
static uint64_t gIdleSeen[32]; static int gIdleN = 0;
static long long gIdleMs = 0;
static int gIdleTicks = 0;
static int gIdlePR = 0, gIdlePRdice = 0, gIdleRS = 0, gIdleRSk = 0;

static int gCaSeen = 0, gCaDice = 0, gCaDecoded = 0;
static int gPredOk = 0, gPredMiss = 0, gSeedMatch = 0;
static BOOL gOverlayBuilt = NO;
static BOOL gVt188Ok = NO, gVt198Ok = NO;

static long long nowMs(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000LL;
}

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

static void diagPass(NSString *s) { gDiagPass++; logLine([@"[DIAG] [PASS] " stringByAppendingString:s]); }
static void diagFail(NSString *s) { gDiagFail++; logLine([@"[DIAG] [FAIL] " stringByAppendingString:s]); }
static void diagWarn(NSString *s) { gDiagWarn++; logLine([@"[DIAG] [WARN] " stringByAppendingString:s]); }
static void diagSkip(NSString *s) { gDiagSkip++; logLine([@"[DIAG] [SKIP] " stringByAppendingString:s]); }
static void diagUnk(NSString *s)  { gDiagUnk++;  logLine([@"[DIAG] [UNKNOWN] " stringByAppendingString:s]); }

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
    updateLabel([NSString stringWithFormat:@"NEXT: %@", n]);
    updateStat([NSString stringWithFormat:@"st%lld %@", gRSState, gInfo ?: @"-"], UIColor.whiteColor);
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

static BOOL writeMem(uint64_t addr, void *buf, size_t len) {
    vm_address_t page = (vm_address_t)(addr & ~(uint64_t)4095);
    vm_size_t sz = ((addr + len + 4095) & ~(uint64_t)4095) - page;
    vm_protect(mach_task_self(), page, sz, NO, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    kern_return_t kr = vm_write(mach_task_self(), (vm_address_t)addr, (vm_address_t)buf, (mach_msg_type_number_t)len);
    return kr == KERN_SUCCESS;
}

static BOOL readCStrAt(uint64_t addr, char *out, size_t n) {
    if (addr < 0x10000ULL) return NO;
    if (!readMem(addr, out, n - 1)) return NO;
    out[n - 1] = 0;
    for (size_t i = 0; i < n; i++) {
        if (out[i] == 0) return i > 0;
        if ((unsigned char)out[i] < 0x20 || (unsigned char)out[i] > 0x7e) return NO;
    }
    return NO;
}

static BOOL isCodePtr(uint64_t v) {
    if (v & 3) return NO;
    if (!gUFBase) return NO;
    if (v < gUFBase) return NO;
    if (v > gUFBase + 0x8000000ULL) return NO;
    return YES;
}

static void regionOf(uint64_t a, uint64_t *baseOut, size_t *sizeOut) {
    vm_address_t addr = a & ~(uint64_t)4095;
    for (int k = 0; k < 64; k++) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        vm_address_t region = addr;
        vm_region_flavor_t flavor = VM_REGION_BASIC_INFO_64;
        mach_port_t object_name = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &region, &size, flavor,
                                        (vm_region_info_t)&info, &count, &object_name);
        if (kr != KERN_SUCCESS) return;
        if (a >= region && a < region + size) {
            if ((info.protection & VM_PROT_WRITE) && size >= 0x1000 && size <= (vm_size_t)400 * 1024 * 1024) {
                *baseOut = region;
                *sizeOut = size;
            }
            return;
        }
        addr = region + size;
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

static uint32_t inv_xs(uint32_t y) {
    uint32_t x = y;
    x ^= x << 5;
    x ^= x << 10;
    x ^= x << 20;
    x ^= x >> 17;
    x ^= x << 13;
    x ^= x << 26;
    return x;
}

static void seedQ(uint64_t seed, uint32_t *Q) {
    uint32_t s = (uint32_t)(seed & 0xFFFFFFFFu);
    for (int k = 0; k < 16; k++) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; Q[k] = s; }
    Q[15] = (uint32_t)((seed >> 32) ^ (seed & 0xFFFFFFFFu));
}

static uint64_t seedFromQ(const uint32_t *Q) {
    uint32_t lo = inv_xs(Q[0]);
    uint32_t hi = Q[15] ^ lo;
    return ((uint64_t)hi << 32) | lo;
}

static BOOL validSeed(uint64_t seed, const uint32_t *Q) {
    uint32_t Qv[16];
    seedQ(seed, Qv);
    for (int k = 0; k < 16; k++) if (Qv[k] != Q[k]) return NO;
    return YES;
}

static BOOL isDiceSeed(uint64_t seed) {
    uint64_t k = seed ^ gRSSeed;
    if (k == 0) return NO;
    return k < (1ULL << 24);
}

static void simulate(uint64_t seed, long long state, int *a, int *b) {
    if (state < 0 || state > 2000000) return;
    uint32_t Q[16];
    seedQ(seed, Q);
    uint32_t c = 362436, idx = 15;
    for (long long k = 0; k < state; k++) cmwcStep(Q, &c, &idx);
    cmwcStep(Q, &c, &idx);
    uint32_t v1 = Q[idx];
    cmwcStep(Q, &c, &idx);
    uint32_t v2 = Q[idx];
    *a = 1 + (int)(((uint64_t)v1 * 6) >> 32);
    *b = 1 + (int)(((uint64_t)v2 * 6) >> 32);
}

#pragma mark - hooks

static void queueLine(const char *s, int len) {
    if (len > 500) len = 500;
    int next = (gQT + 1) & 7;
    if (next == gQH) return;
    memcpy(gQ[gQT], s, len);
    gQ[gQT][len] = 0;
    gQT = next;
}

static void addSeed(uint64_t seed) {
    for (int i = 0; i < gSeedRingN; i++) if (gSeedRing[i] == seed) return;
    if (gSeedRingN < 16) gSeedRing[gSeedRingN++] = seed;
    else {
        for (int k = 1; k < 16; k++) gSeedRing[k - 1] = gSeedRing[k];
        gSeedRing[15] = seed;
    }
}

static void captureSeed(void *self) {
    uint64_t a = (uint64_t)self;
    regionOf(a, &gHeapAddr, &gHeapSize);
    for (int i = 0; i < gSeenN; i++) if (gSeenSelf[i] == a) return;
    if (gSeenN < 16) gSeenSelf[gSeenN++] = a;
    else {
        for (int i = 1; i < 16; i++) gSeenSelf[i - 1] = gSeenSelf[i];
        gSeenSelf[15] = a;
    }

    uint64_t qptr = 0;
    uint32_t c = 0, i = 0, cnt = 0;
    readMem(a + 0x20, &qptr, 8);
    readMem(a + 0x28, &c, 4);
    readMem(a + 0x2c, &i, 4);
    readMem(a + 0x30, &cnt, 4);
    if (cnt != 0 || qptr < 0x100000000ULL) return;
    uint32_t Q[16];
    if (!readMem(qptr + 0x20, Q, sizeof(Q))) return;
    uint64_t seed = seedFromQ(Q);
    if (!validSeed(seed, Q)) return;
    if (!isDiceSeed(seed)) return;
    addSeed(seed);

    long long t = nowMs();
    int first = (t - gLastCapMs) > 2000;
    gLastCapMs = t;

    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp),
                     "NEWPR self=%llx seed=%llu k=%llu st=%lld first=%d",
                     (unsigned long long)a, (unsigned long long)seed,
                     (unsigned long long)(seed ^ gRSSeed), gRSState, first);
    queueLine(tmp, n);

    int d1 = 0, d2 = 0;
    simulate(seed, gRSState, &d1, &d2);
    n = snprintf(tmp, sizeof(tmp), "PREDICT %d,%d st=%lld seed=%llu self=%llx first=%d",
                 d1, d2, gRSState, (unsigned long long)seed, (unsigned long long)a, first);
    queueLine(tmp, n);

    if (first) {
        gNextA = d1; gNextB = d2;
        refreshUI();
    }
}

static uint32_t hook188(void *self) {
    gHookCalls188++;
    captureSeed(self);
    uint32_t (*orig)(void *) = (uint32_t (*)(void *))gOrig188;
    if (!orig) return 0;
    return orig(self);
}

static uint32_t hook198(void *self, int a, int b) {
    gHookCalls198++;
    captureSeed(self);
    uint32_t (*orig)(void *, int, int) = (uint32_t (*)(void *, int, int))gOrig198;
    if (!orig) return 0;
    return orig(self, a, b);
}

static void flushBufs(void) {
    while (gQH != gQT) {
        int h = gQH;
        gQH = (gQH + 1) & 7;
        logLine([NSString stringWithUTF8String:gQ[h]]);
    }
}

#pragma mark - scan

typedef void (*RegCB)(uint8_t *base, size_t len, uint64_t ra);
static unsigned long long gPassBytes;
static uint64_t gPRStr[8]; static int gPRStrCnt;
static uint64_t gCls[16]; static int gClsCnt;
static uint64_t gPRClass = 0;
static uint64_t gU16[16]; static int gU16Cnt;
static long long gBestSt = -1;
static int gRegions = 0, gWritableRegions = 0;
static unsigned long long gRegionBytes = 0, gWritableBytes = 0;
static int gAllRS = 0, gDiceRS = 0;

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
        gRegions++;
        if (info.protection & VM_PROT_WRITE) { gWritableRegions++; gWritableBytes += size; }
        gRegionBytes += size;
        vm_offset_t data = 0;
        mach_msg_type_number_t dsz = 0;
        if (vm_read(mach_task_self(), region, (vm_size_t)size, &data, &dsz) != KERN_SUCCESS) continue;
        scanned += dsz;
        cb((uint8_t *)data, (size_t)dsz, (uint64_t)region);
        vm_deallocate(mach_task_self(), data, dsz);
    }
    gPassBytes = scanned;
}

static void cbStr(uint8_t *base, size_t len, uint64_t ra) {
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
            gAllRS++;
            uint64_t k = (uint64_t)sd ^ gRSSeed;
            if (sd == gRSSeed) {
                gDiceRS++;
                if (st > gBestSt) { gBestSt = st; gBestRS = obj; gRSState = st; gRSIter = it; }
            } else if (k < (1ULL << 24)) {
                gIdleRSk++;
                logLine([NSString stringWithFormat:@"RSK obj=%llx state=%lld seed=%llu iter=%lld k=%llu",
                         obj, st, sd, it, (unsigned long long)k]);
            }
        }
    }
}

static void cbInst(uint8_t *base, size_t len, uint64_t ra) {
    if (!gPRClass) return;
    for (size_t off = 0; off + 0x40 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (v != gPRClass) continue;
        uint64_t oa = ra + off;
        uint64_t qptr = 0;
        uint32_t c = 0, i = 0, cnt = 0;
        if (!readMem(oa + 0x20, &qptr, 8)) continue;
        if (!readMem(oa + 0x28, &c, 4)) continue;
        if (!readMem(oa + 0x2c, &i, 4)) continue;
        if (!readMem(oa + 0x30, &cnt, 4)) continue;
        if (i > 15 || c == 0 || c > 0x1d0a0f70u) continue;
        if (qptr < 0x100000000ULL) continue;
        uint32_t Q[16];
        if (!readMem(qptr + 0x20, Q, sizeof(Q))) continue;
        uint64_t seed = seedFromQ(Q);
        if (!validSeed(seed, Q)) continue;
        uint64_t k = seed ^ gRSSeed;
        if (k < (1ULL << 24)) {
            addSeed(seed);
            logLine([NSString stringWithFormat:@"INSTPR addr=%llx cnt=%u seed=%llu k=%llu st=%lld",
                     oa, cnt, (unsigned long long)seed, (unsigned long long)k, gRSState]);
            if (cnt == 0) {
                int d1 = 0, d2 = 0;
                simulate(seed, gRSState, &d1, &d2);
                logLine([NSString stringWithFormat:@"PREDICT %d,%d st=%lld seed=%llu self=%llx",
                         d1, d2, gRSState, (unsigned long long)seed, (unsigned long long)oa]);
                gNextA = d1; gNextB = d2;
            }
        }
    }
}

static void checkClass(uint64_t cp) {
    char nm[64]; nm[0] = 0;
    char ns[128]; ns[0] = 0;
    uint64_t np = 0, nsp = 0;
    readMem(cp + 0x10, &np, 8);
    readMem(cp + 0x18, &nsp, 8);
    BOOL okN = readCStrAt(np, nm, sizeof(nm));
    BOOL okS = readCStrAt(nsp, ns, sizeof(ns));
    if (okN && okS && strcmp(nm, "PseudoRandom") == 0 && strncmp(ns, "PierPlay", 8) == 0 && !gPRClass) {
        gPRClass = cp;
        logLine([NSString stringWithFormat:@"PRCLASS %llx", cp]);
        diagPass([NSString stringWithFormat:@"PRCLASS %llx name=PseudoRandom ns=%s", cp, ns]);
    }
}

static void refreshRS(void) {
    gU16Cnt = 0; gBestRS = 0; gBestSt = -1; gAllRS = 0; gDiceRS = 0; gIdleRSk = 0;
    walkRegions(cbU16, NO);
    walkRegions(cbRS, NO);
    logLine([NSString stringWithFormat:@"RSSCAN best=%llx st=%lld iter=%lld all=%d dice=%d rsk=%d",
             gBestRS, gRSState, gRSIter, gAllRS, gDiceRS, gIdleRSk]);
    if (gBestRS) regionOf(gBestRS, &gRSPoolAddr, &gRSPoolSize);
}

static void diagSummary(void) {
    logLine(@"--- DIAG SUMMARY ---");
    logLine([NSString stringWithFormat:@"[DIAG] PASS=%d FAIL=%d WARN=%d SKIP=%d UNKNOWN=%d",
             gDiagPass, gDiagFail, gDiagWarn, gDiagSkip, gDiagUnk]);
    logLine([NSString stringWithFormat:@"[DIAG] uf=%llx hooked=%d calls188=%d calls198=%d",
             gUFBase, gHooked, gHookCalls188, gHookCalls198]);
    logLine([NSString stringWithFormat:@"[DIAG] rs=%llx st=%lld iter=%lld pool=%llx/%zu",
             gBestRS, gRSState, gRSIter, gRSPoolAddr, gRSPoolSize]);
    logLine([NSString stringWithFormat:@"[DIAG] heap=%llx/%zu idleTicks=%d pr=%d prdice=%d rs=%d rsk=%d",
             gHeapAddr, gHeapSize, gIdleTicks, gIdlePR, gIdlePRdice, gIdleRS, gIdleRSk]);
    logLine([NSString stringWithFormat:@"[DIAG] ca=%d decoded=%d dice=%d predOk=%d predMiss=%d seedMatch=%d",
             gCaSeen, gCaDecoded, gCaDice, gPredOk, gPredMiss, gSeedMatch]);
    logLine([NSString stringWithFormat:@"[DIAG] vt188=%d vt198=%d overlay=%d",
             gVt188Ok, gVt198Ok, gOverlayBuilt]);
}

static void diagEnvironment(void) {
    NSDictionary *info = [NSBundle mainBundle].infoDictionary;
    NSString *bid = info[@"CFBundleIdentifier"] ?: @"?";
    NSString *ver = info[@"CFBundleShortVersionString"] ?: @"?";
    NSString *build = info[@"CFBundleVersion"] ?: @"?";
    NSString *osv = [UIDevice currentDevice].systemVersion ?: @"?";
    struct utsname u;
    uname(&u);
    logLine([NSString stringWithFormat:@"[DIAG] ENV device=%s ios=%@ app=%@ %@(%@) images=%u",
             u.machine, osv, bid, ver, build, _dyld_image_count()]);
    diagPass([NSString stringWithFormat:@"bundle %@ v%@ (%@)", bid, ver, build]);
}

static void installHooks(void) {
    if (gHooked) return;
    gRegions = 0; gWritableRegions = 0; gRegionBytes = 0; gWritableBytes = 0;
    refreshRS();
    diagPass([NSString stringWithFormat:@"regions readable=%d writable=%d bytes=%llu/%llu",
              gRegions, gWritableRegions, gRegionBytes, gWritableBytes]);
    if (gBestRS) diagPass([NSString stringWithFormat:@"RandomState st=%lld iter=%lld all=%d dice=%d rsk=%d",
                           gRSState, gRSIter, gAllRS, gDiceRS, gIdleRSk]);
    else diagFail(@"RandomState not found");

    gPRStrCnt = 0; gClsCnt = 0; gPRClass = 0;
    walkRegions(cbStr, NO);
    walkRegions(cbCls, NO);
    for (int j = 0; j < gClsCnt; j++) checkClass(gCls[j]);
    if (!gPRClass) { diagFail(@"PseudoRandom class not found"); gHooked = 1; return; }

    walkRegions(cbInst, YES);
    if (gHeapAddr) diagPass([NSString stringWithFormat:@"heap base=%llx size=%zu", gHeapAddr, gHeapSize]);
    else diagWarn(@"heap region not set at install");

    uint64_t v188 = 0, v198 = 0;
    readMem(gPRClass + 0x188, &v188, 8);
    readMem(gPRClass + 0x198, &v198, 8);
    logLine([NSString stringWithFormat:@"VT188=%llx VT198=%llx", v188, v198]);
    gVt188Ok = isCodePtr(v188);
    gVt198Ok = isCodePtr(v198);
    if (gVt188Ok) diagPass([NSString stringWithFormat:@"VT188 code ptr %llx", v188]);
    else diagFail([NSString stringWithFormat:@"VT188 not a code ptr (%llx)", v188]);
    if (gVt198Ok) diagPass([NSString stringWithFormat:@"VT198 code ptr %llx", v198]);
    else diagFail([NSString stringWithFormat:@"VT198 not a code ptr (%llx)", v198]);

    if (gVt188Ok) {
        gOrig188 = v188;
        uint64_t ours = (uint64_t)(uintptr_t)&hook188;
        BOOL ok = writeMem(gPRClass + 0x188, &ours, 8);
        uint64_t back = 0;
        readMem(gPRClass + 0x188, &back, 8);
        logLine([NSString stringWithFormat:@"PATCH188 ok=%d back=%llx", ok, back]);
        if (ok && back == ours) diagPass(@"PATCH188 verified");
        else diagFail(@"PATCH188 not verified");
    }
    if (gVt198Ok) {
        gOrig198 = v198;
        uint64_t ours = (uint64_t)(uintptr_t)&hook198;
        BOOL ok = writeMem(gPRClass + 0x198, &ours, 8);
        uint64_t back = 0;
        readMem(gPRClass + 0x198, &back, 8);
        logLine([NSString stringWithFormat:@"PATCH198 ok=%d back=%llx", ok, back]);
        if (ok && back == ours) diagPass(@"PATCH198 verified");
        else diagFail(@"PATCH198 not verified");
    }
    gHooked = 1;
}

static void scanAll(void) {
    diagEnvironment();
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        if (strstr(nm, "UnityFramework")) {
            gUFBase = (uint64_t)_dyld_get_image_header(i);
            logLine([NSString stringWithFormat:@"UFBASE %llx", gUFBase]);
            break;
        }
    }
    if (gUFBase) diagPass([NSString stringWithFormat:@"UnityFramework base %llx", gUFBase]);
    else diagFail(@"UnityFramework base not found");
    installHooks();
    if (gOverlayBuilt) diagPass(@"overlay built");
    else diagWarn(@"overlay not built yet");
    gInfo = @"done";
    refreshUI();
    diagSummary();
}

#pragma mark - idle scan

static void idleScan(void) {
    if (!gPRClass || !gHeapAddr || !gHeapSize) return;
    long long t = nowMs();
    if (t - gIdleMs < 2000) return;
    gIdleMs = t;
    gIdleTicks++;

    int pr = 0, prdice = 0;
    vm_offset_t data = 0;
    mach_msg_type_number_t dsz = 0;
    if (vm_read(mach_task_self(), (vm_address_t)gHeapAddr, (vm_size_t)gHeapSize, &data, &dsz) == KERN_SUCCESS) {
        const uint8_t *base = (const uint8_t *)data;
        for (size_t off = 0; off + 0x40 <= (size_t)dsz; off += 8) {
            uint64_t v;
            memcpy(&v, base + off, 8);
            if (v != gPRClass) continue;
            pr++;
            uint64_t oa = gHeapAddr + off;
            uint64_t qptr = 0;
            uint32_t c = 0, i = 0, cnt = 0;
            if (!readMem(oa + 0x20, &qptr, 8)) continue;
            if (!readMem(oa + 0x28, &c, 4)) continue;
            if (!readMem(oa + 0x2c, &i, 4)) continue;
            if (!readMem(oa + 0x30, &cnt, 4)) continue;
            if (i > 15 || c == 0 || c > 0x1d0a0f70u) continue;
            if (qptr < 0x100000000ULL) continue;
            uint32_t Q[16];
            if (!readMem(qptr + 0x20, Q, sizeof(Q))) continue;
            uint64_t seed = seedFromQ(Q);
            if (!validSeed(seed, Q)) continue;
            uint64_t k = seed ^ gRSSeed;
            if (k >= (1ULL << 24)) continue;
            prdice++;
            int dup = 0;
            for (int j = 0; j < gIdleN; j++) if (gIdleSeen[j] == oa) dup = 1;
            if (!dup && gIdleN < 32) gIdleSeen[gIdleN++] = oa;
            if (!dup) {
                int d1 = 0, d2 = 0;
                simulate(seed, gRSState, &d1, &d2);
                logLine([NSString stringWithFormat:@"IDLEPR addr=%llx cnt=%u seed=%llu k=%llu st=%lld pred=%d,%d",
                         oa, cnt, (unsigned long long)seed, (unsigned long long)k, gRSState, d1, d2]);
            }
        }
        vm_deallocate(mach_task_self(), data, dsz);
    }
    gIdlePR = pr; gIdlePRdice = prdice;

    int rs = 0, rsk = 0;
    if (gRSPoolAddr && gRSPoolSize) {
        vm_offset_t d2 = 0;
        mach_msg_type_number_t ds2 = 0;
        if (vm_read(mach_task_self(), (vm_address_t)gRSPoolAddr, (vm_size_t)gRSPoolSize, &d2, &ds2) == KERN_SUCCESS) {
            const uint8_t *b2 = (const uint8_t *)d2;
            for (size_t off = 0; off + 0x40 <= (size_t)ds2; off += 8) {
                uint64_t v;
                memcpy(&v, b2 + off, 8);
                if (v < 0x10000ULL) continue;
                int isCtx = 0;
                for (int j = 0; j < gU16Cnt; j++) if (v == gU16[j]) isCtx = 1;
                if (!isCtx) continue;
                uint64_t obj = gRSPoolAddr + off - 0x10;
                long long st = 0, it = 0;
                unsigned long long sd = 0;
                if (!readMem(obj + 0x18, &st, 8)) continue;
                if (!readMem(obj + 0x20, &sd, 8)) continue;
                if (!readMem(obj + 0x28, &it, 8)) continue;
                if (st < 0 || st > 100000000LL || sd == 0) continue;
                rs++;
                uint64_t k = (uint64_t)sd ^ gRSSeed;
                if (k != 0 && k < (1ULL << 24)) {
                    rsk++;
                    logLine([NSString stringWithFormat:@"IDLERS obj=%llx state=%lld seed=%llu iter=%lld k=%llu",
                             obj, st, sd, it, (unsigned long long)k]);
                }
            }
            vm_deallocate(mach_task_self(), d2, ds2);
        }
    }
    gIdleRS = rs; gIdleRSk = rsk;

    if ((gIdleTicks % 5) == 1)
        logLine([NSString stringWithFormat:@"IDLE tick=%d pr=%d prdice=%d rs=%d rsk=%d st=%lld heap=%llx/%zu",
                 gIdleTicks, pr, prdice, rs, rsk, gRSState, gHeapAddr, gHeapSize]);
}

#pragma mark - pref watcher

static void pollDefaults(void) {
    @try {
        flushBufs();
        idleScan();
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
        } else if (cur < gLastGo) gLastGo = (int)cur;
        if (!gLoadedScan && [[d[@"Is_Game_Fully_Loaded"] description] isEqualToString:@"1"]) {
            gLoadedScan = YES;
            logLine(@"LOADED -> scan");
            dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanAll(); });
        }
    } @catch (NSException *e) {
        diagFail([NSString stringWithFormat:@"PREF exc %@", e.reason]);
    }
}

#pragma mark - .ca watcher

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
            gCaSeen++;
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
            gCaDecoded++;
            NSMutableData *dec = [NSMutableData dataWithLength:dn];
            uint8_t *p = dec.mutableBytes;
            for (NSUInteger i = 0; i < dn; i++) p[i] = (uint8_t)(b[i] ^ k);
            int d1 = 0, d2 = 0;
            if (scanDice((const uint8_t *)dec.bytes + off, dn - (NSUInteger)off, 0, &d1, &d2)) {
                gCaDice++;
                logLine([NSString stringWithFormat:@"DICE %@ %d,%d", n, d1, d2]);
                BOOL okp = (gNextA == d1 && gNextB == d2);
                if (okp) gPredOk++; else gPredMiss++;
                logLine([NSString stringWithFormat:@"CHK pred=%d,%d real=%d,%d %@",
                         gNextA, gNextB, d1, d2, okp ? @"MATCH" : @"MISS"]);
                for (int i = 0; i < gSeedRingN; i++) {
                    int a = 0, b2 = 0;
                    simulate(gSeedRing[i], gRSState, &a, &b2);
                    if (a == d1 && b2 == d2) {
                        gSeedMatch++;
                        logLine([NSString stringWithFormat:@"SEEDMATCH seed=%llu st=%lld",
                                 (unsigned long long)gSeedRing[i], gRSState]);
                    }
                }
                gSeenN = 0;
                gSeedRingN = 0;
                gLastCapMs = 0;
                dispatch_async(dispatch_get_global_queue(0, 0), ^{ refreshRS(); });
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
        if (!ck) { diagSkip(@"CKContainer not present"); return; }
        Method m = class_getClassMethod(ck, NSSelectorFromString(@"defaultContainer"));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^id(id self) { return nil; }));
        Method m2 = class_getClassMethod(ck, NSSelectorFromString(@"containerWithIdentifier:"));
        if (m2) method_setImplementation(m2, imp_implementationWithBlock(^id(id self, id ident) { return nil; }));
        logLine(@"CloudKit hooked");
    } @catch (NSException *e) {
        diagFail([NSString stringWithFormat:@"CK exc %@", e.reason]);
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
        } else {
            diagSkip(@"DCAppAttestService not present");
        }
    } @catch (NSException *e) {
        diagFail([NSString stringWithFormat:@"DC exc %@", e.reason]);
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

#pragma mark - network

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
    diagSummary();
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSString *all = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    UIPasteboard.generalPasteboard.string = all ?: (gLog ?: @"");
    updateLabel([NSString stringWithFormat:@"COPIED %lu", (unsigned long)all.length]);
}
- (void)scanTapped:(id)s {
    logLine(@"USERSCAN tapped");
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ refreshRS(); });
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

        gOverlayBuilt = YES;
        logLine(@"overlay built");
        refreshUI();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE73 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
