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
static NSMutableDictionary *gFileSnap;
static NSMutableDictionary *gKeySnap;
static NSMutableArray *gBodies;
static NSMutableArray *gTable;
static int gCaCount, gKeyCount, gRollCount;
static int gLastGo = -1;
static BOOL gScanDone = NO;
static unsigned long long gHitAddr = 0;
static int gNextA = 0, gNextB = 0;

static NSString *const kcService = @"mm.dice.predictor";

static NSString *kcLoad(void) {
    NSDictionary *q = @{(id)kSecClass: (id)kSecClassGenericPassword,
                        (id)kSecAttrService: kcService,
                        (id)kSecAttrAccount: @"table",
                        (id)kSecReturnData: @YES,
                        (id)kSecMatchLimit: (id)kSecMatchLimitOne};
    CFTypeRef res = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &res) == errSecSuccess && res) {
        NSData *d = (__bridge_transfer NSData *)res;
        return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    }
    return nil;
}

static void kcSave(NSString *s) {
    NSDictionary *q = @{(id)kSecClass: (id)kSecClassGenericPassword,
                        (id)kSecAttrService: kcService,
                        (id)kSecAttrAccount: @"table"};
    SecItemDelete((__bridge CFDictionaryRef)q);
    if (!s.length) return;
    NSMutableDictionary *a = [q mutableCopy];
    a[(id)kSecValueData] = [s dataUsingEncoding:NSUTF8StringEncoding];
    SecItemAdd((__bridge CFDictionaryRef)a, NULL);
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
    gSeenCa = [NSMutableSet new];
    gFileSnap = [NSMutableDictionary new];
    gKeySnap = [NSMutableDictionary new];
    gBodies = [NSMutableArray new];
    gTable = [NSMutableArray new];
    gRollCount = 0;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    BOOL freshInstall = ![ud boolForKey:@"MMInstallMark"];
    if (freshInstall) {
        [ud setBool:YES forKey:@"MMInstallMark"];
        [ud synchronize];
    }
    NSString *saved = kcLoad();
    if (saved.length) {
        NSArray *parts = [saved componentsSeparatedByString:@"|"];
        if (parts.count) {
            gRollCount = [parts[0] intValue];
            for (NSUInteger i = 1; i < parts.count; i++)
                if ([parts[i] length]) [gTable addObject:parts[i]];
        }
    }
    if (freshInstall) gRollCount = 0;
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

static void saveState(void) {
    NSMutableString *s = [NSMutableString stringWithFormat:@"%d", gRollCount];
    for (NSString *e in gTable) [s appendFormat:@"|%@", e];
    kcSave(s);
}

static void refreshPrediction(void) {
    NSString *next = @"?";
    if (gNextA > 0 && gNextB > 0) next = [NSString stringWithFormat:@"%d,%d", gNextA, gNextB];
    else if (gRollCount < (int)gTable.count) next = gTable[gRollCount];
    updateLabel([NSString stringWithFormat:@"NEXT: %@  (#%d)", next, gRollCount + 1]);
    updateStat([NSString stringWithFormat:@"learned: %lu ca: %d mem: %@",
                (unsigned long)gTable.count, gCaCount, gHitAddr ? @"hit" : @"-"], UIColor.whiteColor);
}

#pragma mark - helpers

static uint64_t fnv1a(const void *buf, size_t len) {
    const unsigned char *p = buf;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < len; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}

static NSString *hexStr(NSData *d, NSUInteger max) {
    NSUInteger n = d.length < max ? d.length : max;
    const uint8_t *b = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (NSUInteger i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

static NSString *shortPath(NSString *full) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *cont = [docs stringByDeletingLastPathComponent];
    if ([full hasPrefix:cont]) return [full substringFromIndex:cont.length];
    return full;
}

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

static void walkProto(const uint8_t *b, NSUInteger n, int depth, NSMutableString *out, int *cnt) {
    NSUInteger i = 0;
    while (i < n && *cnt < 1500 && out.length < 12000) {
        uint64_t key = 0;
        if (!readVarint(b, n, &i, &key)) break;
        uint32_t f = (uint32_t)(key >> 3), wt = (uint32_t)(key & 7);
        if (f == 0) { [out appendFormat:@"BAD "]; break; }
        if (wt == 0) {
            uint64_t v = 0;
            if (!readVarint(b, n, &i, &v)) break;
            [out appendFormat:@"%u=%llu ", f, v];
        } else if (wt == 2) {
            uint64_t len = 0;
            if (!readVarint(b, n, &i, &len)) break;
            if (len > n || i + len > n) { [out appendFormat:@"TRUNC%u ", f]; break; }
            BOOL printable = (len > 0 && len <= 64);
            for (uint64_t k = 0; k < len && printable; k++) {
                uint8_t c = b[i + k];
                if (c < 0x20 || c > 0x7e) printable = NO;
            }
            if (printable) {
                [out appendFormat:@"%u=\"%.*s\" ", f, (int)len, (const char *)(b + i)];
            } else if (depth == 0 && (f == 102 || f == 104 || f == 105)) {
                [out appendFormat:@"%u#%llu ", f, len];
            } else if (depth < 5 && len > 2) {
                [out appendFormat:@"%u{ ", f];
                walkProto(b + i, (NSUInteger)len, depth + 1, out, cnt);
                [out appendFormat:@"} "];
            } else {
                [out appendFormat:@"%u#%llu ", f, len];
            }
            i += (NSUInteger)len;
        } else if (wt == 5) {
            i += 4; [out appendFormat:@"%u:32 ", f];
        } else if (wt == 1) {
            i += 8; [out appendFormat:@"%u:64 ", f];
        } else {
            break;
        }
        (*cnt)++;
    }
}

#pragma mark - memory scan

static void scanForSequence(void) {
    @try {
        int32_t pat[64];
        int pn = 0;
        for (int i = 0; i < (int)gTable.count && pn < 60; i++) {
            NSArray *parts = [gTable[i] componentsSeparatedByString:@","];
            if (parts.count != 2) continue;
            pat[pn++] = (int32_t)[parts[0] intValue];
            pat[pn++] = (int32_t)[parts[1] intValue];
        }
        if (pn < 8) {
            logLine([NSString stringWithFormat:@"SCAN skip pairs=%d", pn / 2]);
            return;
        }
        size_t need = (size_t)pn * sizeof(int32_t);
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
            if (size < need || size > (vm_size_t)400 * 1024 * 1024) continue;
            if (scanned > 1200ULL * 1024 * 1024) break;
            vm_offset_t data = 0;
            mach_msg_type_number_t dsz = 0;
            if (vm_read(mach_task_self(), region, (vm_size_t)size, &data, &dsz) != KERN_SUCCESS) continue;
            scanned += size;
            const uint8_t *base = (const uint8_t *)data;
            size_t cnt = (size_t)dsz / 4;
            const int32_t *p32 = (const int32_t *)base;
            for (size_t i = 0; i + (size_t)pn <= cnt; i++) {
                if (p32[i] != pat[0]) continue;
                if (memcmp(p32 + i, pat, need) == 0) {
                    unsigned long long a = (unsigned long long)(region + i * 4);
                    logLine([NSString stringWithFormat:@"SCANHIT %llx", a]);
                    gHitAddr = a;
                    hits++;
                    NSMutableString *nx = [NSMutableString string];
                    int vals[40]; int vn = 0;
                    for (int k = 0; k < 40 && i + (size_t)pn + (size_t)k < cnt; k++) {
                        int32_t v = p32[i + (size_t)pn + (size_t)k];
                        [nx appendFormat:@"%d ", v];
                        if (vn < 40) vals[vn++] = v;
                    }
                    logLine([NSString stringWithFormat:@"SCANNEXT %@", nx]);
                    if (vn >= 2 && vals[0] >= 1 && vals[0] <= 6 && vals[1] >= 1 && vals[1] <= 6) {
                        gNextA = vals[0]; gNextB = vals[1];
                    }
                    if (hits >= 4) break;
                }
            }
            vm_deallocate(mach_task_self(), data, dsz);
            if (hits >= 4) break;
        }
        logLine([NSString stringWithFormat:@"SCAN done scanned=%llu hits=%d", scanned, hits]);
        refreshPrediction();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"SCAN exc %@", e.reason]);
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
            saveState();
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
            const uint8_t *b = dec.bytes;
            NSUInteger dn = dec.length;
            NSMutableString *out = [NSMutableString string];
            int cnt = 0;
            walkProto(b + off, dn - (NSUInteger)off, 0, out, &cnt);
            logLine([NSString stringWithFormat:@"CAPROTO %@ %@", n, out]);
            int d1 = 0, d2 = 0;
            if (scanDice(b + off, dn - (NSUInteger)off, 0, &d1, &d2)) {
                NSString *pair = [NSString stringWithFormat:@"%d,%d", d1, d2];
                logLine([NSString stringWithFormat:@"DICE %@ %@", n, pair]);
                if (gRollCount >= 1) {
                    while ((int)gTable.count < gRollCount) [gTable addObject:@"?"];
                    gTable[gRollCount - 1] = pair;
                    saveState();
                    logLine([NSString stringWithFormat:@"LEARN #%d = %@", gRollCount, pair]);
                    if (!gScanDone && gTable.count >= 6) {
                        gScanDone = YES;
                        dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanForSequence(); });
                    }
                }
                refreshPrediction();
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

#pragma mark - file / keychain diff

static BOOL noisePath(NSString *p) {
    NSString *l = p.lowercaseString;
    if ([l containsString:@"bugsnag"]) return YES;
    if ([l containsString:@"adjust"]) return YES;
    if ([l containsString:@"google"]) return YES;
    if ([l containsString:@"helpshift"]) return YES;
    if ([l containsString:@"facebook"]) return YES;
    if ([l containsString:@"httpstorages"]) return YES;
    if ([l containsString:@"webkit"]) return YES;
    if ([l containsString:@"cookies"]) return YES;
    if ([l containsString:@"unityads"]) return YES;
    if ([l containsString:@"firebase"]) return YES;
    if ([l containsString:@"/apm"]) return YES;
    if ([l containsString:@"appmetrica"]) return YES;
    return NO;
}

static void walkFiles(NSString *dir, NSMutableArray *out, int depth) {
    if (depth > 4 || out.count > 400) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *items = [fm contentsOfDirectoryAtPath:dir error:nil];
    for (NSString *n in items) {
        if (out.count > 400) return;
        NSString *full = [dir stringByAppendingPathComponent:n];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir]) continue;
        if (noisePath(full)) continue;
        if (isDir) {
            if ([n isEqualToString:@"Caches"] || [n isEqualToString:@"Snapshots"]) continue;
            walkFiles(full, out, depth + 1);
        } else {
            if ([n.pathExtension.lowercaseString isEqualToString:@"ca"]) continue;
            if ([n isEqualToString:@"golog.txt"]) continue;
            [out addObject:full];
        }
    }
}

static void pollFiles(void) {
    @try {
        NSMutableArray *files = [NSMutableArray array];
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *lib = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES).firstObject;
        walkFiles(docs, files, 0);
        walkFiles(lib, files, 0);
        NSMutableSet *seen = [NSMutableSet set];
        for (NSString *full in files) {
            [seen addObject:full];
            NSDictionary *at = [NSFileManager.defaultManager attributesOfItemAtPath:full error:nil];
            unsigned long long sz = [at[NSFileSize] unsignedLongLongValue];
            if (sz > 262144) continue;
            NSData *d = [NSData dataWithContentsOfFile:full];
            if (!d) continue;
            uint64_t h = fnv1a(d.bytes, d.length);
            NSDictionary *prev = gFileSnap[full];
            if (!prev) {
                gFileSnap[full] = @{@"h": @(h)};
            } else if ([prev[@"h"] unsignedLongLongValue] != h) {
                logLine([NSString stringWithFormat:@"FILECHG %@ sz=%llu h=%016llx", shortPath(full), sz, h]);
                gFileSnap[full] = @{@"h": @(h)};
            }
        }
        for (NSString *full in gFileSnap.allKeys) {
            if (![seen containsObject:full]) {
                logLine([NSString stringWithFormat:@"FILEDEL %@", shortPath(full)]);
                [gFileSnap removeObjectForKey:full];
            }
        }
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"FILE exc %@", e.reason]);
    }
}

static BOOL keyInteresting(NSString *key) {
    NSString *k = key.lowercaseString;
    return [k containsString:@"scopely"] || [k containsString:@"monopolygo"] ||
           [k containsString:@"withbuddies"] || [k containsString:@"tophat"] ||
           [k containsString:@"playgami"];
}

static void pollKeychain(void) {
    @try {
        NSArray *classes = @[(id)kSecClassGenericPassword, (id)kSecClassInternetPassword, (id)kSecClassKey];
        NSMutableDictionary *now = [NSMutableDictionary new];
        int total = 0;
        for (id cls in classes) {
            NSDictionary *q = @{(id)kSecClass: cls,
                                (id)kSecReturnAttributes: @YES,
                                (id)kSecReturnData: @YES,
                                (id)kSecMatchLimit: (id)kSecMatchLimitAll};
            CFTypeRef res = NULL;
            OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &res);
            if (st != errSecSuccess || !res) continue;
            NSArray *items = (__bridge_transfer NSArray *)res;
            if (![items isKindOfClass:NSArray.class]) continue;
            for (NSDictionary *it in items) {
                if (![it isKindOfClass:NSDictionary.class]) continue;
                total++;
                id svc = it[(id)kSecAttrService];
                id acct = it[(id)kSecAttrAccount];
                NSData *dat = it[(id)kSecValueData];
                if (![dat isKindOfClass:NSData.class]) dat = [NSData data];
                NSString *key = [NSString stringWithFormat:@"%@|%@|%@", cls, svc ?: @"-", acct ?: @"-"];
                uint64_t h = fnv1a(dat.bytes, dat.length);
                NSString *val = [NSString stringWithFormat:@"%llu|%016llx", (unsigned long long)dat.length, h];
                now[key] = val;
                if (keyInteresting(key) && (!gKeySnap[key] || ![gKeySnap[key] isEqualToString:val]))
                    logLine([NSString stringWithFormat:@"KEYCHG %@ len=%lu", key, (unsigned long)dat.length]);
            }
        }
        if (total != gKeyCount) {
            gKeyCount = total;
            logLine([NSString stringWithFormat:@"KCCOUNT total=%d", total]);
        }
        gKeySnap = now;
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"KC exc %@", e.reason]);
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
                if ((tick % 25) == 0) { pollFiles(); pollKeychain(); }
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

#pragma mark - network (bodies via delegate wrapper)

static BOOL isInterestingHost(NSString *h) {
    return [h containsString:@"withbuddies"] || [h containsString:@"tophat"];
}

static BOOL wantsFullBody(NSString *p) {
    return [p containsString:@"clientactionsequences"] ||
           [p containsString:@"get-state"] ||
           [p containsString:@"user-state"];
}

static void logBody(NSString *tag, NSString *path, NSData *d) {
    if (!d.length) return;
    if (wantsFullBody(path)) {
        NSMutableString *out = [NSMutableString string];
        int cnt = 0;
        walkProto(d.bytes, d.length, 0, out, &cnt);
        logLine([NSString stringWithFormat:@"PROTO %@ %@", tag, out]);
    }
}

static void storeBody(NSString *tag, NSData *d) {
    if (!d.length) return;
    @synchronized (gBodies) {
        [gBodies addObject:@{@"tag": tag, @"d": d}];
        while (gBodies.count > 8) [gBodies removeObjectAtIndex:0];
    }
}

@interface MMDel : NSObject
@property (nonatomic, strong) id target;
@property (nonatomic, strong) NSMutableDictionary *bufs;
@end

@implementation MMDel

- (instancetype)initWithTarget:(id)t {
    self = [super init];
    if (self) { _target = t; _bufs = [NSMutableDictionary new]; }
    return self;
}

- (BOOL)respondsToSelector:(SEL)sel {
    if ([super respondsToSelector:sel]) return YES;
    return [self.target respondsToSelector:sel];
}

- (BOOL)conformsToProtocol:(Protocol *)p {
    if ([super conformsToProtocol:p]) return YES;
    return [self.target conformsToProtocol:p];
}

- (BOOL)isKindOfClass:(Class)c {
    if ([super isKindOfClass:c]) return YES;
    return [self.target isKindOfClass:c];
}

- (id)forwardingTargetForSelector:(SEL)sel {
    if ([self.target respondsToSelector:sel]) return self.target;
    return nil;
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
    NSNumber *k = @(task.taskIdentifier);
    @synchronized (self.bufs) {
        NSMutableData *b = self.bufs[k];
        if (!b) { b = [NSMutableData data]; self.bufs[k] = b; }
        if (b.length < 400000) [b appendData:data];
    }
    if ([self.target respondsToSelector:_cmd])
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *))objc_msgSend)
            (self.target, _cmd, session, task, data);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task
    didReceiveResponse:(NSURLResponse *)response
     completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    if ([self.target respondsToSelector:_cmd]) {
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSURLResponse *,
                   void (^)(NSURLSessionResponseDisposition)))objc_msgSend)
            (self.target, _cmd, session, task, response, completionHandler);
    } else {
        completionHandler(NSURLSessionResponseAllow);
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    NSString *p = task.originalRequest.URL.path ?: @"";
    NSNumber *k = @(task.taskIdentifier);
    NSData *body = nil;
    @synchronized (self.bufs) {
        body = [self.bufs[k] copy];
        [self.bufs removeObjectForKey:k];
    }
    if (body.length && wantsFullBody(p)) {
        NSString *tag = [NSString stringWithFormat:@"RESP:%@", shortPathOf(p)];
        storeBody(tag, body);
        logBody(tag, p, body);
    }
    if ([self.target respondsToSelector:_cmd])
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *))objc_msgSend)
            (self.target, _cmd, session, task, error);
}

@end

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
    if (del == nil)
        return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, nil, q);
    MMDel *p = [[MMDel alloc] initWithTarget:del];
    NSURLSession *s = ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, p, q);
    if (s) objc_setAssociatedObject(s, "mm_session_del", p, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return s;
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
    logLine(@"net hooks installed (all)");
}

@interface MMBtn : NSObject
- (void)copyTapped:(id)s;
- (void)scanTapped:(id)s;
- (void)clearTapped:(id)s;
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
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ scanForSequence(); });
}
- (void)clearTapped:(id)s {
    gRollCount = 0;
    [gTable removeAllObjects];
    saveState();
    logLine(@"TABLE cleared");
    refreshPrediction();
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
        s.frame = CGRectMake(0, 88, 100, 44);
        [s setTitle:@"SCAN" forState:UIControlStateNormal];
        [s setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        s.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        s.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [s addTarget:gBtn action:@selector(scanTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:s];

        UIButton *c = [UIButton buttonWithType:UIButtonTypeSystem];
        c.frame = CGRectMake(110, 88, 100, 44);
        [c setTitle:@"CLEAR" forState:UIControlStateNormal];
        [c setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        c.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        c.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [c addTarget:gBtn action:@selector(clearTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:c];

        logLine(@"overlay built");
        refreshPrediction();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE26 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
