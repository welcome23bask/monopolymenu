#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <time.h>
#import <string.h>
#import <stdio.h>
#import <unistd.h>
#import <sys/time.h>
#import <Security/Security.h>
#import <zlib.h>

static NSMutableString *gLog;
static NSFileHandle *gFH;
static time_t gT0;
static NSMutableDictionary *gWatched;
static NSMutableSet *gSeenCa;
static NSMutableDictionary *gFileSnap;
static NSMutableDictionary *gKeySnap;
static NSMutableArray *gBodies;
static int gCaCount;
static int gKeyCount;
static int gRollCount;
static int gLastGo = -1;
static int gD1, gD2;

static void logInit(void) {
    gT0 = time(NULL);
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *at = [fm attributesOfItemAtPath:p error:nil];
    unsigned long long sz = [at[NSFileSize] unsignedLongLongValue];
    if (sz > 4000000ULL) { [fm removeItemAtPath:p error:nil]; }
    if (![fm fileExistsAtPath:p]) [fm createFileAtPath:p contents:nil attributes:nil];
    gFH = [NSFileHandle fileHandleForWritingAtPath:p];
    [gFH seekToEndOfFile];
    gWatched = [NSMutableDictionary new];
    gSeenCa = [NSMutableSet new];
    gFileSnap = [NSMutableDictionary new];
    gKeySnap = [NSMutableDictionary new];
    gBodies = [NSMutableArray new];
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

static void refreshPrediction(void) {
    if (gD1 > 0 && gD2 > 0)
        updateLabel([NSString stringWithFormat:@"ROLL #%d: %d,%d", gRollCount, gD1, gD2]);
    else
        updateLabel([NSString stringWithFormat:@"ROLL #%d", gRollCount]);
    updateStat([NSString stringWithFormat:@"ca: %d", gCaCount], UIColor.whiteColor);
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

static NSData *tryInflate(NSData *d) {
    if (d.length < 6) return nil;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, 15 + 32) != Z_OK) return nil;
    zs.next_in = (Bytef *)d.bytes;
    zs.avail_in = (uInt)d.length;
    NSMutableData *out = [NSMutableData data];
    uint8_t buf[8192];
    int ret = Z_OK;
    do {
        zs.next_out = buf;
        zs.avail_out = sizeof(buf);
        ret = inflate(&zs, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) break;
        NSUInteger have = sizeof(buf) - zs.avail_out;
        if (have) [out appendBytes:buf length:have];
    } while (ret != Z_STREAM_END && out.length < 300000);
    inflateEnd(&zs);
    if (ret == Z_STREAM_END && out.length > 0) return out;
    return nil;
}

#pragma mark - protobuf helpers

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

static BOOL validateProto(const uint8_t *b, NSUInteger n) {
    NSUInteger i = 0;
    int fields = 0;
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
            i += (NSUInteger)len;
        } else if (wt == 5) {
            if (i + 4 > n) return NO;
            i += 4;
        } else if (wt == 1) {
            if (i + 8 > n) return NO;
            i += 8;
        } else {
            return NO;
        }
        fields++;
    }
    return fields >= 2;
}

static int detectKey(NSData *raw) {
    const uint8_t *b = raw.bytes;
    NSUInteger n = raw.length;
    if (n < 20) return -1;
    for (int k = 0; k < 256; k++) {
        if ((b[5] ^ k) != 0x0a) continue;
        if ((b[6] ^ k) != 0x20) continue;
        int ok = 1;
        for (int i = 0; i < 32; i++) {
            uint8_t c = b[7 + i] ^ k;
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { ok = 0; break; }
        }
        if (ok) return k;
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

static void dumpCaProto(NSString *name, NSData *raw) {
    @try {
        int k = detectKey(raw);
        NSData *dec = nil;
        if (k >= 0) {
            dec = xorData(raw, (uint8_t)k);
        } else {
            NSData *x = xorData(raw, 0x45);
            NSData *inf = tryInflate(x);
            if (inf && validateProto((const uint8_t *)inf.bytes, inf.length)) {
                logLine([NSString stringWithFormat:@"CAINFLATE %@ ok", name]);
                dec = inf;
            } else {
                logLine([NSString stringWithFormat:@"CARAW %@ %@", name, hexStr(raw, 128)]);
                return;
            }
        }
        const uint8_t *b = dec.bytes;
        NSUInteger n = dec.length;
        if (n < 12) return;
        NSMutableString *out = [NSMutableString string];
        int cnt = 0;
        walkProto(b + 5, n - 5, 0, out, &cnt);
        logLine([NSString stringWithFormat:@"CAKEY %@ 0x%02x", name, k >= 0 ? k : 0]);
        logLine([NSString stringWithFormat:@"CAPROTO %@ %@", name, out]);
        int d1 = 0, d2 = 0;
        if (scanDice(b + 5, n - 5, 0, &d1, &d2)) {
            logLine([NSString stringWithFormat:@"DICE %@ %d,%d", name, d1, d2]);
            gD1 = d1; gD2 = d2;
            refreshPrediction();
        }
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"CAPROTO exc %@", e.reason]);
    }
}

#pragma mark - body store

static void storeBody(NSString *tag, NSData *d) {
    if (!d.length) return;
    @synchronized (gBodies) {
        [gBodies addObject:@{@"tag": tag, @"d": d}];
        while (gBodies.count > 12) [gBodies removeObjectAtIndex:0];
    }
}

static BOOL wantsFullBody(NSString *p) {
    return [p containsString:@"clientactionsequences"] ||
           [p containsString:@"get-state"] ||
           [p containsString:@"user-state"];
}

static void logBody(NSString *tag, NSString *path, NSData *d) {
    if (!d || !d.length) return;
    if (wantsFullBody(path)) {
        NSMutableString *out = [NSMutableString string];
        int cnt = 0;
        walkProto(d.bytes, d.length, 0, out, &cnt);
        logLine([NSString stringWithFormat:@"PROTO %@ %@", tag, out]);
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
        if (gLastGo < 0) {
            gLastGo = (int)cur;
        } else if (cur > gLastGo) {
            gRollCount += (int)(cur - gLastGo);
            gLastGo = (int)cur;
            [[NSUserDefaults standardUserDefaults] setInteger:gRollCount forKey:@"MMRollCount"];
            [[NSUserDefaults standardUserDefaults] synchronize];
            logLine([NSString stringWithFormat:@"ROLLCOUNT %d", gRollCount]);
            refreshPrediction();
        } else if (cur < gLastGo) {
            gLastGo = (int)cur;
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
            if (d.length) dumpCaProto(n, d);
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

#pragma mark - container file diff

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

static void logFileDiff(NSString *rel, NSData *old, NSData *neu) {
    const uint8_t *o = old.bytes, *n = neu.bytes;
    size_t ol = old.length, nl = neu.length;
    size_t m = ol < nl ? ol : nl;
    size_t i = 0;
    while (i < m && o[i] == n[i]) i++;
    size_t start = i > 8 ? i - 8 : 0;
    NSMutableString *so = [NSMutableString string], *sn = [NSMutableString string];
    for (size_t k = start; k < start + 48; k++) {
        if (k < ol) [so appendFormat:@"%02x", o[k]];
        if (k < nl) [sn appendFormat:@"%02x", n[k]];
    }
    logLine([NSString stringWithFormat:@"FILEDIFF %@ off=%zu oldLen=%zu newLen=%zu old=%@ new=%@",
             rel, i, ol, nl, so, sn]);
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
            NSString *rel = shortPath(full);
            if (!prev) {
                gFileSnap[full] = @{@"h": @(h), @"d": (d.length <= 8192 ? d : [NSData data])};
            } else if ([prev[@"h"] unsignedLongLongValue] != h) {
                NSData *old = prev[@"d"];
                logLine([NSString stringWithFormat:@"FILECHG %@ sz=%llu h=%016llx", rel, sz, h]);
                if (old && old.length) logFileDiff(rel, old, d);
                gFileSnap[full] = @{@"h": @(h), @"d": (d.length <= 8192 ? d : [NSData data])};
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

#pragma mark - keychain diff (filtered to the game)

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
                id agrp = it[(id)kSecAttrAccessGroup];
                NSData *dat = it[(id)kSecValueData];
                if (![dat isKindOfClass:NSData.class]) dat = [NSData data];
                NSString *key = [NSString stringWithFormat:@"%@|%@|%@|%@",
                                 cls, svc ?: @"-", acct ?: @"-", agrp ?: @"-"];
                uint64_t h = fnv1a(dat.bytes, dat.length);
                NSString *val = [NSString stringWithFormat:@"%llu|%016llx",
                                 (unsigned long long)dat.length, h];
                now[key] = val;
                if (keyInteresting(key) &&
                    (!gKeySnap[key] || ![gKeySnap[key] isEqualToString:val])) {
                    logLine([NSString stringWithFormat:@"KEYCHG %@ len=%lu h=%016llx data=%@",
                             key, (unsigned long)dat.length, h, hexStr(dat, 96)]);
                }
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
                if ((tick % 5) == 0) {
                    pollFiles();
                    pollKeychain();
                }
                if ((tick % 10) == 0) {
                    refreshPrediction();
                }
                tick++;
            }
        }
    });
}

#pragma mark - integrity hooks

static void hookCloudKit(void) {
    @try {
        Class ck = NSClassFromString(@"CKContainer");
        if (!ck) { logLine(@"CKContainer missing"); return; }
        Method m = class_getClassMethod(ck, NSSelectorFromString(@"defaultContainer"));
        if (m) {
            method_setImplementation(m, imp_implementationWithBlock(^id(id self) {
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

#pragma mark - network

static BOOL isInterestingHost(NSString *h) {
    return [h containsString:@"withbuddies"] || [h containsString:@"tophat"];
}

static void logReq(NSURLRequest *req, NSString *via) {
    if (!req) return;
    NSString *h = req.URL.host ?: @"";
    if (!isInterestingHost(h)) return;
    logLine([NSString stringWithFormat:@"REQ[%@] %@ %@%@",
             via, req.HTTPMethod ?: @"?", h, shortPathOf(req.URL.path)]);
}

static void handleResponseBody(NSURLRequest *req, NSData *d, NSURLResponse *r, NSError *e) {
    NSString *h = req.URL.host ?: @"";
    if (!isInterestingHost(h)) return;
    NSInteger code = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 0;
    NSString *p = req.URL.path ?: @"";
    if (code != 200) {
        logLine([NSString stringWithFormat:@"RESP %ld %@ err=%ld",
                 (long)code, shortPathOf(p), (long)(e ? e.code : 0)]);
        return;
    }
    if (d.length && wantsFullBody(p)) {
        NSString *tag = [NSString stringWithFormat:@"RESP:%@", shortPathOf(p)];
        storeBody(tag, d);
        logBody(tag, p, d);
    }
}

#pragma mark - session delegate wrapper

@interface MMDel : NSObject
@property (nonatomic, strong) id target;
@property (nonatomic, strong) NSMutableDictionary *bufs;
@end

@implementation MMDel

- (instancetype)initWithTarget:(id)t {
    self = [super init];
    if (self) {
        _target = t;
        _bufs = [NSMutableDictionary new];
    }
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
    if ([self.target respondsToSelector:_cmd]) {
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *))objc_msgSend)
            (self.target, _cmd, session, task, data);
    }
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
    NSURLRequest *req = task.originalRequest;
    NSURLResponse *r = task.response;
    NSInteger code = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 0;
    NSString *p = req.URL.path ?: @"";
    NSNumber *k = @(task.taskIdentifier);
    NSData *body = nil;
    @synchronized (self.bufs) {
        body = [self.bufs[k] copy];
        [self.bufs removeObjectForKey:k];
    }
    if (code == 200 && body.length && wantsFullBody(p)) {
        NSString *tag = [NSString stringWithFormat:@"RESP:%@", shortPathOf(p)];
        storeBody(tag, body);
        logBody(tag, p, body);
    } else if (code != 200) {
        logLine([NSString stringWithFormat:@"RESP %ld %@ err=%ld",
                 (long)code, shortPathOf(p), (long)(error ? error.code : 0)]);
    }
    if ([self.target respondsToSelector:_cmd]) {
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *))objc_msgSend)
            (self.target, _cmd, session, task, error);
    }
}

@end

static IMP o_ch, o_del, o_plain, o_sess, o_url_ch, o_url, o_up_ch, o_up;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    logReq(req, @"ch");
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        handleResponseBody(req, d, r, e);
        if (ch) ch(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, req, wrap);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    logReq(req, @"del");
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, req, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    logReq(req, @"plain");
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, req);
}
static id h_up_ch(id self, SEL _cmd, NSURLRequest *req, NSData *data, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    logReq(req, @"upch");
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        handleResponseBody(req, d, r, e);
        if (ch) ch(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, void (^)(NSData *, NSURLResponse *, NSError *)))o_up_ch)(self, _cmd, req, data, wrap);
}
static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    logReq(req, @"up");
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, req, data);
}
static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    if (del == nil) {
        return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, nil, q);
    }
    logLine([NSString stringWithFormat:@"SESS delegate=%@", NSStringFromClass([del class])]);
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
    logLine(@"net hooks installed (inflate + raw fallback)");
}

@interface MMBtn : NSObject
- (void)copyTapped:(id)s;
- (void)markTapped:(id)s;
- (void)resetTapped:(id)s;
@end
@implementation MMBtn
- (void)copyTapped:(id)s {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"golog.txt"];
    NSString *all = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    UIPasteboard.generalPasteboard.string = all ?: (gLog ?: @"");
    updateLabel([NSString stringWithFormat:@"COPIED %lu", (unsigned long)all.length]);
}
- (void)markTapped:(id)s {
    logLine(@"USERMARK tapped");
    updateLabel(@"MARKED");
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        pollDefaults();
        pollCa();
        pollFiles();
        pollKeychain();
    });
}
- (void)resetTapped:(id)s {
    gRollCount = 0;
    [[NSUserDefaults standardUserDefaults] setInteger:0 forKey:@"MMRollCount"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    logLine(@"ROLLCOUNT reset 0");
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
        gLabel.text = @"ROLL #-";
        gLabel.textColor = UIColor.greenColor;
        gLabel.font = [UIFont boldSystemFontOfSize:20];
        gLabel.textAlignment = NSTextAlignmentCenter;
        gLabel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
        [gWin.rootViewController.view addSubview:gLabel];

        gStat = [[UILabel alloc] initWithFrame:CGRectMake(0, 44, 320, 44)];
        gStat.text = @"watching";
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
        m.frame = CGRectMake(0, 88, 100, 44);
        [m setTitle:@"MARK" forState:UIControlStateNormal];
        [m setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        m.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        m.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [m addTarget:gBtn action:@selector(markTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:m];

        UIButton *r = [UIButton buttonWithType:UIButtonTypeSystem];
        r.frame = CGRectMake(110, 88, 100, 44);
        [r setTitle:@"RESET" forState:UIControlStateNormal];
        [r setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        r.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        r.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.8];
        [r addTarget:gBtn action:@selector(resetTapped:) forControlEvents:UIControlEventTouchUpInside];
        [gWin.rootViewController.view addSubview:r];

        logLine(@"overlay built");
        refreshPrediction();
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"overlay exc %@", e.reason]);
    }
}

__attribute__((constructor)) static void start(void) {
    logInit();
    logLine([NSString stringWithFormat:@"=== start %ld build=STATE19 ===", (long)time(NULL)]);
    hookCloudKit();
    hookDeviceCheck();
    installNetHooks();
    setTrustPrefs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ buildOverlay(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(0, 0), ^{ startWatcher(); });
}
