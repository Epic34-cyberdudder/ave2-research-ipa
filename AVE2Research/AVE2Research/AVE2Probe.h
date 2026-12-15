/*
 * AVE2Probe — AppleAVE2 input validation research for A16/iOS 26.5.2
 *
 * Adapted from CVE-2026-84607 / Hcamael-family research (originally A19/26.6.2).
 * These CVEs were patched in 26.7+. iOS 26.5.2 predates the patches.
 *
 * Tests whether the same input validation gaps exist on A16 silicon.
 * Does NOT exploit — probes acceptance of out-of-bounds parameters
 * and logs results for analysis.
 *
 * LEGAL: Security research on owned device. DMCA §1201(f)(j).
 */

#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, ProbeStatus) {
    ProbeStatusPending = 0,
    ProbeStatusRunning,
    ProbeStatusAccepted,    // parameter accepted — bug likely present
    ProbeStatusRejected,    // parameter rejected — may be patched or different
    ProbeStatusPanic,       // triggered kernel panic (check crash logs)
    ProbeStatusError,       // test infrastructure error
};

@interface ProbeResult : NSObject
@property (nonatomic, copy) NSString *testName;
@property (nonatomic, copy) NSString *paramName;
@property (nonatomic, assign) int paramValue;
@property (nonatomic, assign) int osStatus;
@property (nonatomic, assign) ProbeStatus status;
@property (nonatomic, copy) NSString *detail;
@property (nonatomic, strong) NSDate *timestamp;
+ (instancetype)resultWithName:(NSString *)name param:(NSString *)param
                         value:(int)value status:(int)osStatus;
@end

typedef void (^ProbeProgressBlock)(ProbeResult *result);

@interface AVE2Probe : NSObject

// Tier 1: NumberOfTemporalLayers off-by-one (CVE-2026-84607 family)
// Tests whether temporal layer count 8 is accepted (patched limit: <7)
+ (NSArray<ProbeResult *> *)probeTemporalLayerOOB:(ProbeProgressBlock)progress;

// Tier 1b: log2_max_minus4 overflow
// Tests whether values >12 are accepted (patched limit: <=12)
+ (NSArray<ProbeResult *> *)probeLog2MaxOverflow:(ProbeProgressBlock)progress;

// Tier 2: VPS/SPS/PPS bound probing
// Tests AlphaLayerID, RepFormatIndex, NumberOfSlices, ChromaQPOffset
+ (NSArray<ProbeResult *> *)probeVPSSPSPPSBounds:(ProbeProgressBlock)progress;

// Tier 3: AlphaLayerID=255 sentinel (Hcamael-family)
// *** WARNING: This WILL cause kernel panic if the bug exists ***
// Tests whether AlphaLayerID=255 triggers firmware rejection + deferred DART fault
+ (NSArray<ProbeResult *> *)probeAlphaLayerSentinel:(ProbeProgressBlock)progress;

// Tier 4: IOKit direct — probe AppleAVE2 service availability and selectors
+ (NSArray<ProbeResult *> *)probeIOKitDirect:(ProbeProgressBlock)progress;

// Tier 5: chroot(2) entitlement check (CVE-2026-43689)
// Tests whether chroot syscall is allowed without entitlement
+ (NSArray<ProbeResult *> *)probeChrootEntitlement:(ProbeProgressBlock)progress;

// Full sweep — runs tiers 1, 1b, 2, 4, 5 (skips tier 3 panic trigger)
+ (NSArray<ProbeResult *> *)runFullSweep:(ProbeProgressBlock)progress;

// Export results as JSON
+ (NSData *)exportResultsAsJSON:(NSArray<ProbeResult *> *)results;

@end
