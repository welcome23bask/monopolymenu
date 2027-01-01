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
#import <Security/Security.h>

static NSMutableString *gLog;
static NSFileHandle *gFH;
static time_t gT0;
static int gRollCount;
static int gLastGo = -1;
static BOOL gLoadedScan = NO;
static NSString *gInfo;

static uint64_t gUFBase = 0;
static uint64_t gOrig188 = 0, gOrig198 = 0;
static volatile int gHooked = 0;

static char gQ[32][512];
static volatile int gQH = 0, gQT = 0;

static uint64_t gBestRS = 0;
static long long gRSState = 0;
static unsigned long long gRSSeed = 18446744072600298928ULL;
static long long gRSIter = 1;
static int gNextA = 0, gNextB = 0;

static uint64_t gSeenSelf[16]; static int gSeenN = 0;
static long long gLastCapMs = 0;

static int gCaCount = 0;
static int gCapCount = 0;
static long long gLastNewMs = 0;
static int gLastA = 0, gLastB = 0;
static unsigned long long gLastK = 0;
static int gLastFirst = 0;

typedef struct { uint64_t addr; long long st; unsigned long long sd; long long it; } RSRec;
static RSRec gRSList[64];
static int gRSN = 0;

static uint64_t gDecClass = 0;
static uint64_t gFacClass = 0;
static uint64_t gOrigFac4 = 0, gOrigFac5 = 0, gOrigFac6 = 0, gOrigFac7 = 0;
static void findDecorAsync(uint64_t selfAddr);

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
static UILabel *gLast;
static UIWindow *gWin;

static void updateLabel(NSString *t) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gLabel) gLabel.text = t; });
}

static void refreshUI(void) {
    NSString *n = (gNextA > 0 && gNextB > 0) ?
        [NSString stringWithFormat:@"%d,%d", gNextA, gNextB] : @"?";
    NSString *st = [NSString stringWithFormat:@"st%lld cap=%d ca=%d %@",
                    gRSState, gCapCount, gCaCount, gInfo ?: @"-"];
    NSString *lt = gCapCount ?
        [NSString stringWithFormat:@"LAST %d,%d k=%llu ca=%d %@",
         gLastA, gLastB, gLastK, gCaCount, gLastFirst ? @"FIRST" : @"-"] : @"LAST -";
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gLabel) gLabel.text = [@"NEXT: " stringByAppendingString:n];
        if (gStat) { gStat.text = st; gStat.textColor = UIColor.whiteColor; }
        if (gLast) gLast.text = lt;
    });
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

static BOOL looksLikeClass(uint64_t cp) {
    int n = 0;
    for (uint64_t o = 0x100; o < 0x400; o += 8) {
        uint64_t v = 0;
        if (readMem(cp + o, &v, 8) && isCodePtr(v)) n++;
    }
    return n >= 2;
}

static NSString *il2str(void *p) {
    if (!p) return @"?";
    int32_t len = 0;
    if (!readMem((uint64_t)p + 0x10, &len, 4)) return @"?";
    if (len < 0 || len > 64) return @"?";
    uint16_t buf[65];
    if (!readMem((uint64_t)p + 0x14, buf, (size_t)len * 2)) return @"?";
    buf[len] = 0;
    return [NSString stringWithCharacters:buf length:(NSUInteger)len];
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
    x ^= x << 5; x ^= x << 10; x ^= x << 20;
    x ^= x >> 17; x ^= x << 13; x ^= x << 26;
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
    int next = (gQT + 1) & 31;
    if (next == gQH) return;
    memcpy(gQ[gQT], s, len);
    gQ[gQT][len] = 0;
    gQT = next;
}

static void captureSeed(void *self) {
    uint64_t a = (uint64_t)self;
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

    long long t = nowMs();
    int first = (t - gLastCapMs) > 2000;
    long long gap = gLastNewMs ? (t - gLastNewMs) : -1;
    gLastCapMs = t;
    gLastNewMs = t;
    gCapCount++;

    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "NEWPR #%d seed=%llu k=%llu ca=%d gap=%lld st=%lld first=%d",
                     gCapCount, (unsigned long long)seed,
                     (unsigned long long)(seed ^ gRSSeed), gCaCount, gap, gRSState, first);
    queueLine(tmp, n);

    int d1 = 0, d2 = 0;
    simulate(seed, gRSState, &d1, &d2);
    n = snprintf(tmp, sizeof(tmp), "PREDICT %d,%d st=%lld", d1, d2, gRSState);
    queueLine(tmp, n);

    if (first) dispatch_async(dispatch_get_global_queue(0, 0), ^{ findDecorAsync(a); });

    gLastA = d1; gLastB = d2; gLastK = seed ^ gRSSeed; gLastFirst = first;
    if (first) { gNextA = d1; gNextB = d2; }
    refreshUI();
}

static uint32_t hook188(void *self) {
    captureSeed(self);
    uint32_t (*orig)(void *) = (uint32_t (*)(void *))gOrig188;
    if (!orig) return 0;
    return orig(self);
}

static uint32_t hook198(void *self, int a, int b) {
    captureSeed(self);
    uint32_t (*orig)(void *, int, int) = (uint32_t (*)(void *, int, int))gOrig198;
    if (!orig) return 0;
    return orig(self, a, b);
}

static void *hookFac4(void *self, void *ctx) {
    @try {
        NSString *s = il2str(ctx);
        char tmp[256];
        int n = snprintf(tmp, sizeof(tmp), "FAC4 %s", s.UTF8String);
        queueLine(tmp, n);
    } @catch (NSException *e) {}
    void *(*orig)(void *, void *) = (void *(*)(void *, void *))gOrigFac4;
    if (!orig) return 0;
    return orig(self, ctx);
}

static void *hookFac5(void *self, void *ctx, int offset) {
    @try {
        NSString *s = il2str(ctx);
        char tmp[256];
        int n = snprintf(tmp, sizeof(tmp), "FAC5 %s offset=%d", s.UTF8String, offset);
        queueLine(tmp, n);
    } @catch (NSException *e) {}
    void *(*orig)(void *, void *, int) = (void *(*)(void *, void *, int))gOrigFac5;
    if (!orig) return 0;
    return orig(self, ctx, offset);
}

static void *hookFac6(void *self, void *ctx) {
    @try {
        NSString *s = il2str(ctx);
        char tmp[256];
        int n = snprintf(tmp, sizeof(tmp), "FAC6 %s", s.UTF8String);
        queueLine(tmp, n);
    } @catch (NSException *e) {}
    void *(*orig)(void *, void *) = (void *(*)(void *, void *))gOrigFac6;
    if (!orig) return 0;
    return orig(self, ctx);
}

static void *hookFac7(void *self, void *ctx, int offset) {
    @try {
        NSString *s = il2str(ctx);
        char tmp[256];
        int n = snprintf(tmp, sizeof(tmp), "FAC7 %s offset=%d", s.UTF8String, offset);
        queueLine(tmp, n);
    } @catch (NSException *e) {}
    void *(*orig)(void *, void *, int) = (void *(*)(void *, void *, int))gOrigFac7;
    if (!orig) return 0;
    return orig(self, ctx, offset);
}

static void flushBufs(void) {
    while (gQH != gQT) {
        int h = gQH;
        gQH = (gQH + 1) & 31;
        logLine([NSString stringWithUTF8String:gQ[h]]);
    }
}

#pragma mark - scan

typedef void (*RegCB)(uint8_t *base, size_t len, uint64_t ra);
static uint64_t gPRStr[16]; static int gPRStrCnt;
static uint64_t gCls[32]; static int gClsCnt;
static uint64_t gPRClass = 0;
static uint64_t gU16[16]; static int gU16Cnt;
static long long gBestSt = -1;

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
}

static uint64_t gFindTarget = 0;
static int gFindDone = 0;

static void cbFind(uint8_t *base, size_t len, uint64_t ra) {
    if (gFindDone) return;
    uint64_t *p = (uint64_t *)base;
    size_t n = len / 8;
    for (size_t i = 0; i < n; i++) {
        if (p[i] != gFindTarget) continue;
        uint64_t fieldAddr = ra + (uint64_t)i * 8;
        if (fieldAddr < 0x20) continue;
        uint64_t objBase = fieldAddr - 0x20;
        uint64_t klass = 0;
        if (!readMem(objBase, &klass, 8)) continue;
        uint64_t sp = 0;
        if (!readMem(objBase + 0x18, &sp, 8) || sp < 0x10000ULL) continue;
        long long s = 0, it = 0;
        unsigned long long sd = 0;
        if (!readMem(sp + 0x18, &s, 8)) continue;
        if (!readMem(sp + 0x20, &sd, 8)) continue;
        if (!readMem(sp + 0x28, &it, 8)) continue;
        if (sd != gRSSeed) continue;
        char nm[64]; nm[0] = 0;
        uint64_t np = 0;
        readMem(klass + 0x10, &np, 8);
        if (!readCStrAt(np, nm, sizeof(nm))) nm[0] = 0;
        char tmp[320];
        int nn = snprintf(tmp, sizeof(tmp),
                          "DECOR2 st=%lld seed=%llu iter=%lld xor=%llu cls=%llx %s obj=%llx st=%llx",
                          s, sd, it, (unsigned long long)(sd ^ it), klass, nm, objBase, sp);
        queueLine(tmp, nn);
        gDecClass = klass;
        gFindDone = 1;
        return;
    }
}

static void findDecorAsync(uint64_t selfAddr) {
    gFindTarget = selfAddr;
    gFindDone = 0;
    walkRegions(cbFind, NO);
    if (!gFindDone) queueLine("DECOR2 none", 11);
}

static void cbStr(uint8_t *base, size_t len, uint64_t ra) {
    static const char *names[3] = { "PseudoRandom", "CappedRandomStateDecorator", "StatefulRandomFactory" };
    for (int ni = 0; ni < 3; ni++) {
        const char *nd = names[ni];
        size_t nl = strlen(nd);
        for (size_t i = 0; i + nl < len; i++) {
            if (base[i] != nd[0]) continue;
            if (memcmp(base + i, nd, nl) != 0) continue;
            if (base[i + nl] != 0) continue;
            if (gPRStrCnt >= 16) continue;
            uint64_t a = ra + i;
            int dup = 0;
            for (int j = 0; j < gPRStrCnt; j++) if (gPRStr[j] == a) dup = 1;
            if (dup) continue;
            gPRStr[gPRStrCnt++] = a;
        }
    }
}

static void cbCls(uint8_t *base, size_t len, uint64_t ra) {
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (v < 0x10000ULL) continue;
        for (int j = 0; j < gPRStrCnt; j++) {
            if (v != gPRStr[j]) continue;
            if (gClsCnt >= 32) continue;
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
            int dup = 0;
            for (int k = 0; k < gRSN; k++) if (gRSList[k].addr == obj) dup = 1;
            if (!dup && gRSN < 64) {
                gRSList[gRSN].addr = obj;
                gRSList[gRSN].st = st;
                gRSList[gRSN].sd = sd;
                gRSList[gRSN].it = it;
                gRSN++;
            }
            if (sd == gRSSeed && st > gBestSt) {
                gBestSt = st; gBestRS = obj; gRSState = st; gRSIter = it;
            }
        }
    }
}

static void checkClass(uint64_t cp) {
    if (!looksLikeClass(cp)) return;
    char nm[64]; nm[0] = 0;
    char ns[128]; ns[0] = 0;
    uint64_t np = 0, nsp = 0;
    readMem(cp + 0x10, &np, 8);
    readMem(cp + 0x18, &nsp, 8);
    BOOL okN = readCStrAt(np, nm, sizeof(nm));
    BOOL okS = readCStrAt(nsp, ns, sizeof(ns));
    if (!okN) return;
    if (strcmp(nm, "PseudoRandom") == 0 && strncmp(ns, "PierPlay", 8) == 0 && !gPRClass) {
        gPRClass = cp;
        logLine([NSString stringWithFormat:@"PRCLASS %llx", cp]);
    }
    if (strcmp(nm, "CappedRandomStateDecorator") == 0) {
        logLine([NSString stringWithFormat:@"DECCLASS %llx", cp]);
    }
    if (strcmp(nm, "StatefulRandomFactory") == 0) {
        logLine([NSString stringWithFormat:@"FACCLASS %llx", cp]);
    }
}

static void refreshRS(void) {
    gU16Cnt = 0; gBestRS = 0; gBestSt = -1; gRSN = 0;
    walkRegions(cbU16, NO);
    walkRegions(cbRS, NO);
    logLine([NSString stringWithFormat:@"RS st=%lld iter=%lld n=%d", gRSState, gRSIter, gRSN]);
    for (int i = 0; i < gRSN && i < 20; i++) {
        if (gRSList[i].sd != gRSSeed) continue;
        logLine([NSString stringWithFormat:@"RSL %llx st=%lld it=%lld",
                 gRSList[i].addr, gRSList[i].st, gRSList[i].it]);
    }
    refreshUI();
}

static void patchSlot(uint64_t cp, uint64_t off, uint64_t want, uint64_t *orig, void *hook, const char *tag) {
    uint64_t v = 0;
    readMem(cp + off, &v, 8);
    if (v != want) {
        logLine([NSString stringWithFormat:@"%s off=%llx want=%llx got=%llx SKIP", tag, off, want, v]);
        return;
    }
    *orig = v;
    uint64_t ours = (uint64_t)(uintptr_t)hook;
    BOOL ok = writeMem(cp + off, &ours, 8);
    uint64_t back = 0;
    readMem(cp + off, &back, 8);
    logLine([NSString stringWithFormat:@"%s off=%llx write=%d back=%llx", tag, off, ok, back]);
}

static void installHooks(void) {
    if (gHooked) return;
    refreshRS();

    gPRStrCnt = 0; gClsCnt = 0; gPRClass = 0;
    walkRegions(cbStr, NO);
    walkRegions(cbCls, NO);
    logLine([NSString stringWithFormat:@"STRN=%d CLSN=%d base=%llx", gPRStrCnt, gClsCnt, gUFBase]);
    for (int j = 0; j < gClsCnt; j++) checkClass(gCls[j]);
    if (!gPRClass) { logLine(@"PRCLASS none"); gHooked = 1; return; }

    uint64_t v188 = 0, v198 = 0;
    readMem(gPRClass + 0x188, &v188, 8);
    readMem(gPRClass + 0x198, &v198, 8);
    if (isCodePtr(v188)) {
        gOrig188 = v188;
        uint64_t ours = (uint64_t)(uintptr_t)&hook188;
        writeMem(gPRClass + 0x188, &ours, 8);
    }
    if (isCodePtr(v198)) {
        gOrig198 = v198;
        uint64_t ours = (uint64_t)(uintptr_t)&hook198;
        writeMem(gPRClass + 0x198, &ours, 8);
    }
    logLine([NSString stringWithFormat:@"HOOKED 188=%d 198=%d", gOrig188 ? 1 : 0, gOrig198 ? 1 : 0]);

    for (int j = 0; j < gClsCnt; j++) {
        uint64_t cp = gCls[j];
        if (!looksLikeClass(cp)) continue;
        char nm[64]; nm[0] = 0;
        uint64_t np = 0;
        readMem(cp + 0x10, &np, 8);
        if (!readCStrAt(np, nm, sizeof(nm))) continue;
        if (strcmp(nm, "StatefulRandomFactory") != 0) continue;
        gFacClass = cp;
        patchSlot(cp, 0x178, gUFBase + 0x267bb24ULL, &gOrigFac4, (void *)&hookFac4, "FAC4");
        patchSlot(cp, 0x188, gUFBase + 0x267bc24ULL, &gOrigFac5, (void *)&hookFac5, "FAC5");
        patchSlot(cp, 0x198, gUFBase + 0x267bd58ULL, &gOrigFac6, (void *)&hookFac6, "FAC6");
        patchSlot(cp, 0x1a8, gUFBase + 0x267be8cULL, &gOrigFac7, (void *)&hookFac7, "FAC7");
    }
    gHooked = 1;
}

static void scanAll(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        if (strstr(nm, "UnityFramework")) {
            gUFBase = (uint64_t)_dyld_get_image_header(i);
            break;
        }
    }
    installHooks();
    gInfo = @"ready";
    refreshUI();
}

#pragma mark - pref watcher

static void pollDefaults(void) {
    @try {
        flushBufs();
        NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
        NSInteger cur = [[NSUserDefaults standardUserDefaults] integerForKey:@"Times_Go_Button_Pressed_In_Session"];
        if (gLastGo < 0) gLastGo = (int)cur;
        else if (cur > gLastGo) {
            gRollCount += (int)(cur - gLastGo);
            gLastGo = (int)cur;
            logLine([NSString stringWithFormat:@"ROLLCOUNT %d (tap)", gRollCount]);
        } else if (cur < gLastGo) gLastGo = (int)cur;
        if (!gLoadedScan && [[d[@"Is_Game_Fully_Loaded"] description] isEqualToString:@"1"]) {
            gLoadedScan = YES;
            dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanAll(); });
        }
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"PREF exc %@", e.reason]);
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
            gCaCount++;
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
                logLine([NSString stringWithFormat:@"DICE %d,%d", d1, d2]);
                logLine([NSString stringWithFormat:@"CHK pred=%d,%d real=%d,%d %@",
                         gNextA, gNextB, d1, d2,
                         (gNextA == d1 && gNextB == d2) ? @"MATCH" : @"MISS"]);
                gSeenN = 0;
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
        if (!ck) return;
        Method m = class_getClassMethod(ck, NSSelectorFromString(@"defaultContainer"));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^id(id self) { return nil; }));
        Method m2 = class_getClassMethod(ck, NSSelectorFromString(@"containerWithIdentifier:"));
        if (m2) method_setImplementation(m2, imp_implementationWithBlock(^id(id self, id ident) { return nil; }));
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
    logLine(@"USERSCAN");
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
        gWin.frame = CGRectMake(0, H - 302, 320, 176);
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
        gStat.text = @"starting";
        gStat.textColor = UIColor.whiteColor;
        gStat.font = [UIFont boldSystemFontOfSize:12];
        gStat.textAlignment = NSTextAlignmentCenter;
        gStat.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gStat];

        gLast = [[UILabel alloc] initWithFrame:CGRectMake(0, 88, 320, 44)];
        gLast.text = @"LAST -";
        gLast.textColor = UIColor.greenColor;
        gLast.font = [UIFont boldSystemFontOfSize:13];
        gLast.textAlignment = NSTextAlignmentCenter;
        gLast.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gLast];

        gBtn = [MMBtn new];
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.frame = CGRectMake(240, 0, 80, 44);
        [b setTitle:@"COPY" forState:UIControlStateNormal];
        [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        b.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [b addTarget:gBtn action:@selector(copyTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:b];

        UIButton *s = [UIButton buttonWithType:UIButtonTypeSystem];
        s.frame = CGRectMake(0, 132, 140, 44);
        [s setTitle:@"SCAN" forState:UIControlStateNormal];
        [s setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        s.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        s.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [s addTarget:gBtn action:@selector(scanTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:s];

        refreshUI();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE90 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
