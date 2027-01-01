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
static NSMutableDictionary *gWatched;
static int gRollCount;
static int gLastGo = -1;
static BOOL gLoadedScan = NO;
static NSString *gInfo;

static uint64_t gUFBase = 0;
static uint64_t gCode1[8]; static int gCode1Cnt;
static uint64_t gCode2[8]; static int gCode2Cnt;
static uint64_t gSlot[8]; static int gSlotCnt;
static uint64_t gOrig[8];
static volatile int gHookCalls[8];
static volatile int gHooked = 0;
static char gHookBuf[8][512];
static volatile int gHookBufLen[8];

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
    updateLabel(@"STATE57");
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

#pragma mark - hooks (C only)

static void hookLog(int n, void *self) {
    int c0 = gHookCalls[n];
    if (c0 >= 3) return;
    gHookCalls[n] = c0 + 1;
    uint64_t qptr = 0;
    uint32_t c = 0, i = 0, cnt = 0;
    readMem((uint64_t)self + 0x20, &qptr, 8);
    readMem((uint64_t)self + 0x28, &c, 4);
    readMem((uint64_t)self + 0x2c, &i, 4);
    readMem((uint64_t)self + 0x30, &cnt, 4);
    uint32_t Q[16];
    memset(Q, 0, sizeof(Q));
    if (qptr >= 0x100000000ULL) readMem(qptr + 0x20, Q, sizeof(Q));
    int off = 0;
    off += snprintf(gHookBuf[n] + off, sizeof(gHookBuf[n]) - off,
                    "HOOK%d #%d self=%llx c=%u i=%u cnt=%u Q=", n, c0,
                    (unsigned long long)(uint64_t)self, c, i, cnt);
    for (int k = 0; k < 16 && off < (int)sizeof(gHookBuf[n]) - 12; k++)
        off += snprintf(gHookBuf[n] + off, sizeof(gHookBuf[n]) - off, "%08x ", Q[k]);
    gHookBufLen[n] = off;
}

#define DEF_HOOK(N) \
static uint32_t hook##N(void *self) { \
    hookLog(N, self); \
    uint32_t (*orig)(void *) = (uint32_t (*)(void *))gOrig[N]; \
    if (!orig) return 0; \
    return orig(self); \
}

DEF_HOOK(0) DEF_HOOK(1) DEF_HOOK(2) DEF_HOOK(3)
DEF_HOOK(4) DEF_HOOK(5) DEF_HOOK(6) DEF_HOOK(7)

static void *gHookFns[8] = {(void *)hook0,(void *)hook1,(void *)hook2,(void *)hook3,
                            (void *)hook4,(void *)hook5,(void *)hook6,(void *)hook7};

static void flushHookBufs(void) {
    for (int n = 0; n < 8; n++) {
        if (gHookBufLen[n] > 0) {
            int len = gHookBufLen[n];
            gHookBufLen[n] = 0;
            char tmp[513];
            memcpy(tmp, gHookBuf[n], len);
            tmp[len] = 0;
            logLine([NSString stringWithUTF8String:tmp]);
        }
    }
}

#pragma mark - scan

typedef void (*RegCB)(uint8_t *base, size_t len, uint64_t ra);
static unsigned long long gPassBytes;
static uint64_t gPRStr[8]; static int gPRStrCnt;
static uint64_t gCls[16]; static int gClsCnt;
static uint64_t gPRClass = 0;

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

static void cbCode(uint8_t *base, size_t len, uint64_t ra) {
    static const uint8_t p1[8] = {0xCB,0xED,0x81,0x52,0x4B,0xA1,0xA3,0x72};
    static const uint8_t p2[8] = {0xCC,0xED,0x81,0x52,0x4C,0xA1,0xA3,0x72};
    for (size_t i = 0; i + 8 < len; i++) {
        if (base[i] == 0xCB && memcmp(base + i, p1, 8) == 0) {
            if (gCode1Cnt < 8) { gCode1[gCode1Cnt++] = ra + i; logLine([NSString stringWithFormat:@"CODE1 %llx", ra + i]); }
        } else if (base[i] == 0xCC && memcmp(base + i, p2, 8) == 0) {
            if (gCode2Cnt < 8) { gCode2[gCode2Cnt++] = ra + i; logLine([NSString stringWithFormat:@"CODE2 %llx", ra + i]); }
        }
    }
}

static void cbSlot(uint8_t *base, size_t len, uint64_t ra) {
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, base + off, 8);
        if (!isCodePtr(v)) continue;
        int hit = 0;
        for (int j = 0; j < gCode1Cnt && !hit; j++)
            if (gCode1[j] >= gUFBase && v >= gCode1[j] - 0x80 && v <= gCode1[j] + 0x10) hit = 1;
        for (int j = 0; j < gCode2Cnt && !hit; j++)
            if (gCode2[j] >= gUFBase && v >= gCode2[j] - 0x80 && v <= gCode2[j] + 0x10) hit = 1;
        if (!hit) continue;
        if (gSlotCnt >= 8) return;
        gSlot[gSlotCnt++] = ra + off;
        logLine([NSString stringWithFormat:@"SLOT #%d loc=%llx val=%llx", gSlotCnt - 1, ra + off, v]);
    }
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

static void checkClass(uint64_t cp) {
    char nm[64]; nm[0] = 0;
    char ns[128]; ns[0] = 0;
    uint64_t np = 0, nsp = 0;
    readMem(cp + 0x10, &np, 8);
    readMem(cp + 0x18, &nsp, 8);
    BOOL okN = readCStrAt(np, nm, sizeof(nm));
    BOOL okS = readCStrAt(nsp, ns, sizeof(ns));
    logLine([NSString stringWithFormat:@"CLS %llx name=%s ns=%s ok=%d,%d", cp, nm, ns, okN, okS]);
    if (okN && strcmp(nm, "PseudoRandom") == 0 && !gPRClass) gPRClass = cp;
}

static void dumpClass(uint64_t cp) {
    uint8_t w[0x40];
    if (!readMem(cp, w, sizeof(w))) return;
    NSMutableString *h = [NSMutableString string];
    for (int i = 0; i < 0x40; i++) [h appendFormat:@"%02x", w[i]];
    logLine([NSString stringWithFormat:@"CLSWIN %llx %@", cp, h]);
    for (int off = 0; off < 0x400; off += 8) {
        uint64_t v = 0;
        if (!readMem(cp + off, &v, 8)) break;
        if (isCodePtr(v))
            logLine([NSString stringWithFormat:@"CLSPTR %llx +%03x = %llx", cp, off, v]);
    }
}

static int gPatchN = 0;

static void patchSlot(uint64_t loc, const char *tag) {
    if (gPatchN >= 8) return;
    uint64_t cur = 0;
    if (!readMem(loc, &cur, 8)) return;
    if (!isCodePtr(cur)) { logLine([NSString stringWithFormat:@"SKIP %s loc=%llx val=%llx", tag, loc, cur]); return; }
    int n = gPatchN++;
    gOrig[n] = cur;
    uint64_t ours = (uint64_t)(uintptr_t)gHookFns[n];
    BOOL ok = writeMem(loc, &ours, 8);
    logLine([NSString stringWithFormat:@"PATCH #%d %s loc=%llx orig=%llx ok=%d", n, tag, loc, cur, ok]);
}

static void installHooks(void) {
    if (gHooked) return;
    gCode1Cnt = 0; gCode2Cnt = 0; gSlotCnt = 0; gPRClass = 0; gPatchN = 0;
    walkRegions(cbCode, NO);
    logLine([NSString stringWithFormat:@"CODESCAN c1=%d c2=%d", gCode1Cnt, gCode2Cnt]);

    gPRStrCnt = 0; gClsCnt = 0;
    walkRegions(cbStr, NO);
    walkRegions(cbCls, NO);
    logLine([NSString stringWithFormat:@"CLSSCAN strs=%d cls=%d", gPRStrCnt, gClsCnt]);
    for (int j = 0; j < gClsCnt; j++) {
        checkClass(gCls[j]);
        if (j < 3) dumpClass(gCls[j]);
    }
    if (gPRClass) {
        logLine([NSString stringWithFormat:@"PRCLASS %llx", gPRClass]);
        patchSlot(gPRClass + 0x188, "VT188");
        patchSlot(gPRClass + 0x198, "VT198");
    }

    walkRegions(cbSlot, NO);
    logLine([NSString stringWithFormat:@"SLOTSCAN slots=%d", gSlotCnt]);
    for (int j = 0; j < gSlotCnt && gPatchN < 8; j++) patchSlot(gSlot[j], "SLOT");
    gHooked = 1;
}

static void scanAll(void) {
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
    installHooks();
    gInfo = @"done";
    refreshUI();
}

#pragma mark - network proxy

static IMP o_sess;

@interface MMProxy : NSObject
@property (nonatomic, strong) id target;
@property (nonatomic, strong) NSMutableDictionary *bufs;
@end

@implementation MMProxy
- (BOOL)respondsToSelector:(SEL)sel {
    if (sel == @selector(URLSession:dataTask:didReceiveData:)) return YES;
    if (sel == @selector(URLSession:task:didCompleteWithError:)) return YES;
    return [self.target respondsToSelector:sel];
}
- (BOOL)conformsToProtocol:(Protocol *)p {
    if ([self.target conformsToProtocol:p]) return YES;
    return [super conformsToProtocol:p];
}
- (id)forwardingTargetForSelector:(SEL)sel {
    if ([self.target respondsToSelector:sel]) return self.target;
    return nil;
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
    @synchronized (self) {
        if (!self.bufs) self.bufs = [NSMutableDictionary new];
        NSNumber *k = @(task.taskIdentifier);
        NSMutableData *b = self.bufs[k];
        if (!b) { b = [NSMutableData new]; self.bufs[k] = b; }
        if (b.length < 400000) [b appendData:data];
    }
    if ([self.target respondsToSelector:_cmd])
        [(id)self.target URLSession:session dataTask:task didReceiveData:data];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)err {
    NSData *d = nil;
    @synchronized (self) {
        d = self.bufs[@(task.taskIdentifier)];
        [self.bufs removeObjectForKey:@(task.taskIdentifier)];
    }
    if (d.length > 0 && d.length < 400000) {
        const char *needle = "DICE_ROLL";
        const uint8_t *p = d.bytes;
        for (NSUInteger i = 0; i + 9 < d.length; i++) {
            if (memcmp(p + i, needle, 9) == 0) {
                NSUInteger s = (i > 0x60) ? i - 0x60 : 0;
                NSUInteger e = MIN(d.length, i + 0x60);
                NSMutableString *h = [NSMutableString string];
                for (NSUInteger k = s; k < e; k++) [h appendFormat:@"%02x", p[k]];
                logLine([NSString stringWithFormat:@"GSTATE off=%lu len=%lu %@",
                         (unsigned long)i, (unsigned long)d.length, h]);
                break;
            }
        }
    }
    if ([self.target respondsToSelector:_cmd])
        [(id)self.target URLSession:session task:task didCompleteWithError:err];
}
@end

static id gProxy = nil;

static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    if (del && ![del isKindOfClass:[MMProxy class]]) {
        MMProxy *px = [MMProxy new];
        px.target = del;
        gProxy = px;
        del = px;
    }
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, del, q);
}

#pragma mark - pref watcher

static void pollDefaults(void) {
    @try {
        flushHookBufs();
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

#pragma mark - network

static BOOL isInterestingHost(NSString *h) {
    return [h containsString:@"withbuddies"] || [h containsString:@"tophat"];
}

static IMP o_ch, o_del, o_plain, o_url_ch, o_url, o_up_ch, o_up;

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
    logLine(@"net hooks installed (observer+proxy)");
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
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanAll(); });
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
        gLabel.text = @"STATE57";
        gLabel.textColor = UIColor.greenColor;
        gLabel.font = [UIFont boldSystemFontOfSize:18];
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
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE57 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
