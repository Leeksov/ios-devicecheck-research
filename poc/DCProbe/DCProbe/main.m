// DCProbe — research app for DeviceCheck internals.
// 1) DCDevice.generateToken (public API) and a header breakdown of the opaque token.
// 2) devicecheckd private XPC method baaSignatureForData: called from a sandboxed app:
//    verifies the returned ECDSA signature on-device and decodes the BAA leaf certificate
//    (Apple OID 1.2.840.113635.100.10.1 device-identifier extension).
#import <UIKit/UIKit.h>
#import <DeviceCheck/DeviceCheck.h>
#import <Security/Security.h>
#import <objc/message.h>
#import <sys/utsname.h>
#import <compression.h>
#import <os/log.h>
#import <CommonCrypto/CommonDigest.h>

#pragma mark - minimal DER reader

typedef struct { const uint8_t *p; size_t n; } Buf;

static BOOL derNext(Buf *b, uint8_t *cls, BOOL *cons, uint64_t *tag, Buf *val) {
    if (b->n < 2) return NO;
    size_t i = 0; uint8_t t = b->p[i++];
    *cls = t >> 6; *cons = (t >> 5) & 1; uint64_t tg = t & 0x1f;
    if (tg == 0x1f) { tg = 0; do { if (i >= b->n) return NO; tg = (tg << 7) | (b->p[i] & 0x7f); } while (b->p[i++] & 0x80); }
    if (i >= b->n) return NO;
    size_t len = b->p[i++];
    if (len & 0x80) { size_t k = len & 0x7f; if (k > 4 || i + k > b->n) return NO; len = 0; while (k--) len = (len << 8) | b->p[i++]; }
    if (i + len > b->n) return NO;
    *tag = tg; val->p = b->p + i; val->n = len; b->p += i + len; b->n -= i + len; return YES;
}

static NSData *findExtension(NSData *certDER, NSData *oid) {
    NSRange r = [certDER rangeOfData:oid options:0 range:NSMakeRange(0, certDER.length)];
    if (r.location == NSNotFound) return nil;
    Buf b = { (const uint8_t *)certDER.bytes + NSMaxRange(r), certDER.length - NSMaxRange(r) };
    uint8_t c; BOOL k; uint64_t t; Buf v;
    while (derNext(&b, &c, &k, &t, &v)) {            // skip optional BOOLEAN critical
        if (c == 0 && t == 4) return [NSData dataWithBytes:v.p length:v.n];
    }
    return nil;
}

// Extension value: SET { [PRIVATE fourcc] SEQUENCE { IA5String name, INTEGER | OCTET STRING value } }
static NSArray<NSArray<NSString *> *> *decodeIdentifiers(NSData *ext) {
    NSMutableArray *out = [NSMutableArray array];
    Buf b = { ext.bytes, ext.length }; uint8_t c; BOOL k; uint64_t t; Buf set;
    if (!derNext(&b, &c, &k, &t, &set)) return out;
    Buf item;
    while (derNext(&set, &c, &k, &t, &item)) {
        Buf seq, name, val; uint8_t c2; BOOL k2; uint64_t t2;
        if (!derNext(&item, &c2, &k2, &t2, &seq)) continue;
        if (!derNext(&seq, &c2, &k2, &t2, &name)) continue;
        if (!derNext(&seq, &c2, &k2, &t2, &val)) continue;
        NSString *n = [[NSString alloc] initWithBytes:name.p length:name.n encoding:NSASCIIStringEncoding] ?: @"?";
        NSString *s;
        if (t2 == 2) { uint64_t x = 0; for (size_t i = 0; i < val.n && i < 8; i++) x = (x << 8) | val.p[i]; s = [NSString stringWithFormat:@"%llu (0x%llx)", x, x]; }
        else s = [[NSString alloc] initWithBytes:val.p length:val.n encoding:NSUTF8StringEncoding] ?: [[NSData dataWithBytes:val.p length:val.n] description];
        [out addObject:@[n, s]];
    }
    return out;
}

static NSDictionary *labels(void) {
    return @{ @"CHIP": @"Chip ID", @"ECID": @"ECID (unique chip ID)", @"BORD": @"Board ID", @"bmac": @"Bluetooth MAC",
              @"wmac": @"Wi-Fi MAC", @"imei": @"IMEI", @"meid": @"MEID", @"srnm": @"Serial number", @"udid": @"UDID", @"seid": @"Secure Element ID" };
}

static NSData *rawInflate(NSData *in) {
    size_t cap = 1 << 16; uint8_t *dst = malloc(cap);
    size_t n = compression_decode_buffer(dst, cap, in.bytes, in.length, NULL, COMPRESSION_ZLIB);
    NSData *d = n ? [NSData dataWithBytes:dst length:n] : nil; free(dst); return d;
}


#pragma mark - minimal CBOR reader (RFC 8949 subset: uint, nint, bytes, text, array, map)

@interface CB : NSObject @property const uint8_t *p; @property size_t n; @end
@implementation CB
- (uint64_t)arg:(uint8_t)ai {
    if (ai < 24) return ai;
    size_t k = ai == 24 ? 1 : ai == 25 ? 2 : ai == 26 ? 4 : 8; uint64_t v = 0;
    for (size_t i = 0; i < k && self.n; i++) { v = (v << 8) | *self.p; self.p++; self.n--; }
    return v;
}
- (id)read {
    if (!self.n) return nil;
    uint8_t b = *self.p; self.p++; self.n--;
    uint8_t mt = b >> 5; uint64_t a = [self arg:b & 0x1f];
    switch (mt) {
        case 0: return @(a);
        case 1: return @(-1 - (int64_t)a);
        case 2: { size_t l = MIN(a, self.n); NSData *d = [NSData dataWithBytes:self.p length:l]; self.p += l; self.n -= l; return d; }
        case 3: { size_t l = MIN(a, self.n); NSString *t = [[NSString alloc] initWithBytes:self.p length:l encoding:NSUTF8StringEncoding]; self.p += l; self.n -= l; return t ?: @""; }
        case 4: { NSMutableArray *r = [NSMutableArray array]; for (uint64_t i = 0; i < a; i++) { id x = [self read]; if (x) [r addObject:x]; } return r; }
        case 5: { NSMutableDictionary *r = [NSMutableDictionary dictionary]; for (uint64_t i = 0; i < a; i++) { id k = [self read]; id v = [self read]; if (k && v) r[k] = v; } return r; }
        default: return nil;
    }
}
@end
static id cborDecode(NSData *d) { CB *c = [CB new]; c.p = d.bytes; c.n = d.length; return [c read]; }
static NSData *sha256(NSData *d) { uint8_t h[32]; CC_SHA256(d.bytes, (CC_LONG)d.length, h); return [NSData dataWithBytes:h length:32]; }
static NSString *hexs(NSData *d, NSUInteger max) {
    NSMutableString *s = [NSMutableString string]; const uint8_t *b = d.bytes;
    for (NSUInteger i = 0; i < MIN(d.length, max); i++) [s appendFormat:@"%02x", b[i]];
    if (d.length > max) [s appendString:@"…"]; return s;
}
// authenticatorData: rpIdHash(32) flags(1) signCount(4) [aaguid(16) credIdLen(2) credId credPubKey(COSE)]
static NSArray *authDataRows(NSData *ad) {
    NSMutableArray *r = [NSMutableArray array];
    if (ad.length < 37) return r;
    const uint8_t *p = ad.bytes; uint32_t cnt = (p[33] << 24) | (p[34] << 16) | (p[35] << 8) | p[36];
    [r addObject:@[@"authData.rpIdHash", hexs([ad subdataWithRange:NSMakeRange(0, 32)], 32)]];
    [r addObject:@[@"authData.flags", [NSString stringWithFormat:@"0x%02x (UP=%d UV=%d AT=%d ED=%d)", p[32], p[32] & 1, (p[32] >> 2) & 1, (p[32] >> 6) & 1, (p[32] >> 7) & 1]]];
    [r addObject:@[@"authData.signCount", [NSString stringWithFormat:@"%u", cnt]]];
    if (ad.length >= 55 && (p[32] & 0x40)) {
        NSData *aaguid = [ad subdataWithRange:NSMakeRange(37, 16)];
        NSString *ag = [[NSString alloc] initWithData:aaguid encoding:NSASCIIStringEncoding];
        uint16_t l = (p[53] << 8) | p[54];
        [r addObject:@[@"authData.aaguid", [NSString stringWithFormat:@"%@ (%@)", hexs(aaguid, 16), [ag stringByTrimmingCharactersInSet:NSCharacterSet.controlCharacterSet]]]];
        [r addObject:@[@"authData.credentialId", ad.length >= 55u + l ? [[ad subdataWithRange:NSMakeRange(55, l)] base64EncodedStringWithOptions:0] : @"?"]];
        if (ad.length > 55u + l) {
            NSDictionary *cose = cborDecode([ad subdataWithRange:NSMakeRange(55 + l, ad.length - 55 - l)]);
            [r addObject:@[@"authData.credentialPublicKey (COSE)", [NSString stringWithFormat:@"kty=%@ alg=%@ crv=%@ x=%@ y=%@", cose[@1], cose[@3], cose[@-1], hexs(cose[@-2], 8), hexs(cose[@-3], 8)]]];
        }
    }
    return r;
}

#pragma mark - UI

@interface Row : NSObject @property NSString *k, *v; @end
@implementation Row @end
static Row *R(NSString *k, NSString *v) { Row *r = [Row new]; r.k = k; r.v = v ?: @"—"; return r; }

@interface VC : UITableViewController
@property NSMutableArray<NSString *> *titles;
@property NSMutableArray<NSMutableArray<Row *> *> *sections;
@property NSMutableDictionary *report;
@end

@implementation VC
- (instancetype)init { return [super initWithStyle:UITableViewStyleInsetGrouped]; }
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"DCProbe";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Copy report" style:UIBarButtonItemStylePlain target:self action:@selector(copyReport)];
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(run)];
    [self run];
}
- (void)setRows:(NSArray<Row *> *)rows section:(NSString *)title {
    for (Row *r in rows) os_log(OS_LOG_DEFAULT, "DCPROBE [%{public}@] %{public}@ = %{public}@", title, r.k, r.v);
    dispatch_async(dispatch_get_main_queue(), ^{
        NSUInteger i = [self.titles indexOfObject:title];
        if (i == NSNotFound) { [self.titles addObject:title]; [self.sections addObject:[rows mutableCopy]]; }
        else self.sections[i] = [rows mutableCopy];
        [self.tableView reloadData];
    });
}
- (void)run {
    self.titles = [NSMutableArray array]; self.sections = [NSMutableArray array]; self.report = [NSMutableDictionary dictionary];
    [self.tableView reloadData];
    struct utsname u; uname(&u);
    NSString *model = [NSString stringWithUTF8String:u.machine];
    self.report[@"device"] = @{ @"model": model, @"os": UIDevice.currentDevice.systemVersion };
    [self setRows:@[R(@"Model", model), R(@"iOS", UIDevice.currentDevice.systemVersion),
                    R(@"Bundle ID", NSBundle.mainBundle.bundleIdentifier)] section:@"Device"];
    [self setRows:@[R(@"Status", @"running…")] section:@"DCDevice.generateToken (public API)"];
    [self setRows:@[R(@"Status", @"running…")] section:@"devicecheckd baaSignatureForData: (private XPC)"];
    [self setRows:@[R(@"Status", @"running…")] section:@"App Attest (DCAppAttestService)"];
    [self runToken]; [self runBAA];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ [self runAppAttest]; });
}

- (void)runToken {
    NSString *sec = @"DCDevice.generateToken (public API)";
    BOOL sup = DCDevice.currentDevice.isSupported;
    [DCDevice.currentDevice generateTokenWithCompletionHandler:^(NSData *t, NSError *e) {
        NSMutableArray *rows = [NSMutableArray arrayWithObject:R(@"isSupported", sup ? @"YES" : @"NO")];
        if (!t) { [rows addObject:R(@"Error", e.description)]; [self setRows:rows section:sec]; return; }
        const uint8_t *p = t.bytes; uint32_t ver = 0, plen = 0;
        if (t.length > 154) { memcpy(&ver, p, 4); memcpy(&plen, p + 150, 4); }
        [rows addObjectsFromArray:@[R(@"Token size", [NSString stringWithFormat:@"%lu bytes", (unsigned long)t.length]),
            R(@"Format version", [NSString stringWithFormat:@"%u", ver]),
            R(@"Apple server key (prefix)", t.length > 85 ? [[t subdataWithRange:NSMakeRange(20, 8)] description] : nil),
            R(@"Ephemeral key (prefix)", t.length > 150 ? [[t subdataWithRange:NSMakeRange(85, 8)] description] : nil),
            R(@"Encrypted payload", [NSString stringWithFormat:@"%u bytes (AES-256-GCM)", plen])]];
        self.report[@"token"] = [t base64EncodedStringWithOptions:0];
        [self setRows:rows section:sec];
    }];
}

- (void)runBAA {
    NSString *sec = @"devicecheckd baaSignatureForData: (private XPC)";
    Class ifc = NSClassFromString(@"DCDeviceMetadataInterface");
    if (!ifc) { [self setRows:@[R(@"Error", @"DCDeviceMetadataInterface not found")] section:sec]; return; }
    NSXPCInterface *i = ((id (*)(id, SEL))objc_msgSend)(ifc, NSSelectorFromString(@"XPCInterface"));
    NSXPCConnection *c = ((id (*)(id, SEL, id, NSUInteger))objc_msgSend)([NSXPCConnection alloc], NSSelectorFromString(@"initWithMachServiceName:options:"), @"com.apple.devicecheckd", 0);
    c.remoteObjectInterface = i; [c resume];
    id proxy = [c remoteObjectProxyWithErrorHandler:^(NSError *e) { [self setRows:@[R(@"XPC error", e.description)] section:sec]; }];
    NSString *msgStr = [NSString stringWithFormat:@"dcprobe-%@", NSUUID.UUID.UUIDString];
    NSData *msg = [msgStr dataUsingEncoding:NSUTF8StringEncoding];
    void (^cb)(NSData *, NSData *, NSError *) = ^(NSData *sig, NSData *att, NSError *e) {
        NSMutableArray *rows = [NSMutableArray array];
        if (!sig || !att) { [rows addObject:R(@"Result", @"rejected")]; [rows addObject:R(@"Error", e.description)]; [self setRows:rows section:sec]; [c invalidate]; return; }
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:rawInflate(att) ?: [NSData data] options:0 error:nil];
        NSArray *certs = j[@"certs"];
        NSData *leafDER = certs.count ? [[NSData alloc] initWithBase64EncodedString:certs[0] options:0] : nil;
        SecCertificateRef leaf = leafDER ? SecCertificateCreateWithData(NULL, (__bridge CFDataRef)leafDER) : NULL;
        BOOL ok = NO;
        if (leaf) { SecKeyRef k = SecCertificateCopyKey(leaf);
            ok = k && SecKeyVerifySignature(k, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)msg, (__bridge CFDataRef)sig, NULL);
            if (k) CFRelease(k); }
        [rows addObject:R(@"Signed message", msgStr)];
        [rows addObject:R(@"Signature", [NSString stringWithFormat:@"%lu bytes ECDSA P-256", (unsigned long)sig.length])];
        [rows addObject:R(@"Signature valid (leaf key)", ok ? @"YES" : @"NO")];
        [rows addObject:R(@"Certificates returned", [NSString stringWithFormat:@"%lu", (unsigned long)certs.count])];
        for (NSString *b64 in certs) {
            NSData *d = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
            SecCertificateRef cr = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)d);
            NSString *summary = cr ? (__bridge_transfer NSString *)SecCertificateCopySubjectSummary(cr) : @"?";
            [rows addObject:R(@"Certificate", summary)]; if (cr) CFRelease(cr);
        }
        [self setRows:rows section:sec];
        const uint8_t oidBytes[] = {0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x0a, 0x01, 0x04};
        NSData *ext = leafDER ? findExtension(leafDER, [NSData dataWithBytes:oidBytes length:11]) : nil;
        NSMutableArray *ids = [NSMutableArray array]; NSMutableDictionary *rid = [NSMutableDictionary dictionary];
        for (NSArray *kv in decodeIdentifiers(ext ?: [NSData data])) {
            [ids addObject:R(labels()[kv[0]] ? [NSString stringWithFormat:@"%@ (%@)", labels()[kv[0]], kv[0]] : kv[0], kv[1])];
            rid[kv[0]] = kv[1];
        }
        if (!ids.count) [ids addObject:R(@"Extension", @"not found")];
        [self setRows:ids section:@"Identifiers in BAA leaf (OID 1.2.840.113635.100.10.1)"];
        self.report[@"baa"] = @{ @"message": msgStr, @"signature": [sig base64EncodedStringWithOptions:0], @"signatureValid": @(ok), @"certs": certs ?: @[], @"identifiers": rid };
        if (leaf) CFRelease(leaf);
        [c invalidate];
    };
    ((void (*)(id, SEL, id, id))objc_msgSend)(proxy, NSSelectorFromString(@"baaSignatureForData:completion:"), msg, cb);
}


- (void)runAppAttest {
    NSString *sec = @"App Attest (DCAppAttestService)";
    DCAppAttestService *svc = DCAppAttestService.sharedService;
    NSMutableArray *rows = [NSMutableArray arrayWithObject:R(@"isSupported", svc.isSupported ? @"YES" : @"NO")];
    if (!svc.isSupported) { [self setRows:rows section:sec]; return; }
    NSMutableDictionary *rep = [NSMutableDictionary dictionary]; self.report[@"appAttest"] = rep;
    [svc generateKeyWithCompletionHandler:^(NSString *keyId, NSError *e1) {
        [rows addObject:R(@"generateKey → keyId", keyId ?: e1.description)];
        if (!keyId) { [self setRows:rows section:sec]; return; }
        rep[@"keyId"] = keyId;
        NSData *challenge = [[NSString stringWithFormat:@"dcprobe-attest-%@", NSUUID.UUID.UUIDString] dataUsingEncoding:NSUTF8StringEncoding];
        NSData *cdh = sha256(challenge);
        [svc attestKey:keyId clientDataHash:cdh completionHandler:^(NSData *att, NSError *e2) {
            if (!att) { [rows addObject:R(@"attestKey", e2.description)]; [self setRows:rows section:sec]; return; }
            rep[@"attestation"] = [att base64EncodedStringWithOptions:0]; rep[@"attestChallenge"] = [challenge base64EncodedStringWithOptions:0];
            NSDictionary *o = cborDecode(att);
            NSDictionary *st = o[@"attStmt"]; NSArray *x5c = st[@"x5c"]; NSData *ad = o[@"authData"];
            [rows addObject:R(@"attestation size", [NSString stringWithFormat:@"%lu bytes CBOR", (unsigned long)att.length])];
            [rows addObject:R(@"fmt", o[@"fmt"])];
            [rows addObject:R(@"attStmt keys", [[st.allKeys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@", "])];
            for (NSData *c in x5c) {
                SecCertificateRef cr = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)c);
                [rows addObject:R(@"x5c", cr ? (__bridge_transfer NSString *)SecCertificateCopySubjectSummary(cr) : @"?")]; if (cr) CFRelease(cr);
            }
            [rows addObject:R(@"receipt", [NSString stringWithFormat:@"%lu bytes", (unsigned long)[st[@"receipt"] length]])];
            for (NSArray *kv in authDataRows(ad)) [rows addObject:R(kv[0], kv[1])];
            // Apple's documented check: credCert ext 1.2.840.113635.100.8.2 contains SHA256(authData || clientDataHash)
            NSMutableData *nd = [ad mutableCopy]; [nd appendData:cdh]; NSData *nonce = sha256(nd);
            NSData *leaf = x5c.firstObject;
            BOOL nonceOK = leaf && [leaf rangeOfData:nonce options:0 range:NSMakeRange(0, leaf.length)].location != NSNotFound;
            [rows addObject:R(@"nonce SHA256(authData‖clientDataHash) in credCert", nonceOK ? @"YES" : @"NO")];
            NSData *keyIdData = [[NSData alloc] initWithBase64EncodedString:keyId options:0];
            SecCertificateRef lc = leaf ? SecCertificateCreateWithData(NULL, (__bridge CFDataRef)leaf) : NULL;
            SecKeyRef pk = lc ? SecCertificateCopyKey(lc) : NULL;
            NSData *pkRaw = pk ? (__bridge_transfer NSData *)SecKeyCopyExternalRepresentation(pk, NULL) : nil;
            [rows addObject:R(@"keyId == SHA256(credCert public key)", [sha256(pkRaw ?: [NSData data]) isEqualToData:keyIdData] ? @"YES" : @"NO")];
            [self setRows:rows section:sec];
            [self runAssertions:svc keyId:keyId pubKey:pk rows:rows rep:rep left:2];
            if (lc) CFRelease(lc);
        }];
    }];
}

- (void)runAssertions:(DCAppAttestService *)svc keyId:(NSString *)keyId pubKey:(SecKeyRef)pk rows:(NSMutableArray *)rows rep:(NSMutableDictionary *)rep left:(int)left {
    NSString *sec = @"App Attest (DCAppAttestService)";
    if (left == 0) { if (pk) CFRelease(pk); return; }
    if (pk) CFRetain(pk);
    NSData *req = [[NSString stringWithFormat:@"dcprobe-assert-%@", NSUUID.UUID.UUIDString] dataUsingEncoding:NSUTF8StringEncoding];
    NSData *cdh = sha256(req);
    [svc generateAssertion:keyId clientDataHash:cdh completionHandler:^(NSData *as, NSError *e) {
        int idx = 3 - left;
        if (!as) { [rows addObject:R([NSString stringWithFormat:@"assertion #%d", idx], e.description)]; [self setRows:rows section:sec]; if (pk) CFRelease(pk); return; }
        NSDictionary *o = cborDecode(as); NSData *sig = o[@"signature"]; NSData *ad = o[@"authenticatorData"];
        NSMutableData *nd = [ad mutableCopy]; [nd appendData:cdh];
        BOOL ok = pk && SecKeyVerifySignature(pk, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)sha256(nd), (__bridge CFDataRef)sig, NULL);
        NSArray *adr = authDataRows(ad);
        [rows addObject:R([NSString stringWithFormat:@"assertion #%d", idx], [NSString stringWithFormat:@"%lu B, keys %@, signCount %@, sig valid %@",
            (unsigned long)as.length, [[o.allKeys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","], adr.count > 2 ? adr[2][1] : @"?", ok ? @"YES" : @"NO"])];
        rep[[NSString stringWithFormat:@"assertion%d", idx]] = [as base64EncodedStringWithOptions:0];
        [self setRows:rows section:sec];
        [self runAssertions:svc keyId:keyId pubKey:pk rows:rows rep:rep left:left - 1];
        if (pk) CFRelease(pk);
    }];
}

- (void)copyReport {
    NSData *d = [NSJSONSerialization dataWithJSONObject:self.report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:nil];
    UIPasteboard.generalPasteboard.string = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Copied" message:@"Report JSON copied to clipboard." preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { return self.sections.count; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s { return self.sections[s].count; }
- (NSString *)tableView:(UITableView *)t titleForHeaderInSection:(NSInteger)s { return self.titles[s]; }
- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *c = [t dequeueReusableCellWithIdentifier:@"c"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"c"];
    Row *r = self.sections[ip.section][ip.row];
    c.textLabel.text = r.k; c.textLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    c.textLabel.textColor = UIColor.secondaryLabelColor;
    c.detailTextLabel.text = r.v; c.detailTextLabel.numberOfLines = 0;
    c.detailTextLabel.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightRegular];
    c.detailTextLabel.textColor = UIColor.labelColor;
    return c;
}
- (BOOL)tableView:(UITableView *)t shouldShowMenuForRowAtIndexPath:(NSIndexPath *)ip { return YES; }
- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)ip {
    UIPasteboard.generalPasteboard.string = self.sections[ip.section][ip.row].v; [t deselectRowAtIndexPath:ip animated:YES];
}
@end

@interface SD : UIResponder <UIWindowSceneDelegate> @property (strong, nonatomic) UIWindow *window; @end
@implementation SD
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[VC new]];
    [self.window makeKeyAndVisible];
}
@end

@interface AD : UIResponder <UIApplicationDelegate> @end
@implementation AD
- (BOOL)application:(UIApplication *)a didFinishLaunchingWithOptions:(NSDictionary *)o { return YES; }
- (UISceneConfiguration *)application:(UIApplication *)a configurationForConnectingSceneSession:(UISceneSession *)s options:(UISceneConnectionOptions *)o {
    UISceneConfiguration *c = [[UISceneConfiguration alloc] initWithName:@"Default" sessionRole:s.role];
    c.delegateClass = SD.class; return c;
}
@end

int main(int argc, char *argv[]) { @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(AD.class)); } }
