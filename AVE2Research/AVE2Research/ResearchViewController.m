/*
 * ResearchViewController.m — AVE2 Research IPA UI
 *
 * Tiered test runner with real-time log output.
 * Tier 3 (AlphaLayerID=255 panic trigger) requires explicit confirmation.
 */

#import "ResearchViewController.h"
#import "AVE2Probe.h"
#include <sys/utsname.h>

@interface ResearchViewController () <UIDocumentInteractionControllerDelegate>
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIStackView *buttonStack;
@property (nonatomic, strong) NSMutableArray<ProbeResult *> *allResults;
@property (nonatomic, strong) UIDocumentInteractionController *docController;
@property (nonatomic, assign) BOOL running;
@end

@implementation ResearchViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"AVE2 Research";
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.allResults = [NSMutableArray array];

    [self setupUI];
    [self logSystem];
}

- (void)setupUI {
    // Log view
    self.logView = [[UITextView alloc] init];
    self.logView.editable = NO;
    self.logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logView.textColor = [UIColor labelColor];
    self.logView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.logView.layer.cornerRadius = 8;
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;
    self.logView.alwaysBounceVertical = YES;

    // Buttons
    self.buttonStack = [[UIStackView alloc] init];
    self.buttonStack.axis = UILayoutConstraintAxisVertical;
    self.buttonStack.spacing = 8;
    self.buttonStack.translatesAutoresizingMaskIntoConstraints = NO;

    struct { NSString *title; SEL action; UIColor *color; } buttons[] = {
        {@"▶ Full Sweep (Safe)", @selector(runFullSweep), UIColor.systemBlueColor},
        {@"T1: Temporal Layer OOB", @selector(runTier1), UIColor.systemTealColor},
        {@"T1b: log2_max Overflow", @selector(runTier1b), UIColor.systemTealColor},
        {@"T2: VPS/SPS/PPS Bounds", @selector(runTier2), UIColor.systemTealColor},
        {@"T4: IOKit Direct", @selector(runTier4), UIColor.systemIndigoColor},
        {@"T5: chroot(2)", @selector(runTier5), UIColor.systemIndigoColor},
        {@"⚠ T3: Panic Trigger", @selector(confirmTier3), UIColor.systemRedColor},
        {@"📋 Export JSON", @selector(exportJSON), UIColor.systemOrangeColor},
    };

    for (int i = 0; i < 8; i++) {
        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        [btn setTitle:buttons[i].title forState:UIControlStateNormal];
        [btn addTarget:self action:buttons[i].action forControlEvents:UIControlEventTouchUpInside];
        btn.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
        btn.backgroundColor = buttons[i].color;
        [btn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        btn.layer.cornerRadius = 8;
        btn.contentEdgeInsets = UIEdgeInsetsMake(10, 16, 10, 16);
        [self.buttonStack addArrangedSubview:btn];
    }

    // Scroll wrapper for buttons
    UIScrollView *btnScroll = [[UIScrollView alloc] init];
    btnScroll.translatesAutoresizingMaskIntoConstraints = NO;
    btnScroll.showsVerticalScrollIndicator = NO;
    [btnScroll addSubview:self.buttonStack];

    [self.view addSubview:self.logView];
    [self.view addSubview:btnScroll];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        // Buttons at top
        [btnScroll.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8],
        [btnScroll.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],
        [btnScroll.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16],
        [btnScroll.heightAnchor constraintEqualToConstant:200],

        [self.buttonStack.topAnchor constraintEqualToAnchor:btnScroll.topAnchor],
        [self.buttonStack.leadingAnchor constraintEqualToAnchor:btnScroll.leadingAnchor],
        [self.buttonStack.trailingAnchor constraintEqualToAnchor:btnScroll.trailingAnchor],
        [self.buttonStack.bottomAnchor constraintEqualToAnchor:btnScroll.bottomAnchor],
        [self.buttonStack.widthAnchor constraintEqualToAnchor:btnScroll.widthAnchor],

        // Log below
        [self.logView.topAnchor constraintEqualToAnchor:btnScroll.bottomAnchor constant:8],
        [self.logView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],
        [self.logView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16],
        [self.logView.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-8],
    ]];
}

- (void)logSystem {
    struct utsname sys;
    uname(&sys);
    NSString *model = [NSString stringWithUTF8String:sys.machine];
    NSString *release = [NSString stringWithUTF8String:sys.release];
    NSString *version = [[UIDevice currentDevice] systemVersion];

    [self appendLog:[NSString stringWithFormat:
        @"═══ AVE2 Research Probe ═══\n"
        @"Device: %@ | iOS %@ | kernel %@\n"
        @"uid=%d pid=%d\n"
        @"Container: %@\n"
        @"═══════════════════════════\n",
        model, version, release,
        getuid(), getpid(), NSHomeDirectory()]];
}

#pragma mark - Runners

- (void)runFullSweep {
    if (self.running) return;
    [self runAsync:@"Full Sweep" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
        return [AVE2Probe runFullSweep:p];
    }];
}

- (void)runTier1 {
    if (self.running) return;
    [self runAsync:@"Tier 1: Temporal Layer OOB" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
        return [AVE2Probe probeTemporalLayerOOB:p];
    }];
}

- (void)runTier1b {
    if (self.running) return;
    [self runAsync:@"Tier 1b: log2_max Overflow" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
        return [AVE2Probe probeLog2MaxOverflow:p];
    }];
}

- (void)runTier2 {
    if (self.running) return;
    [self runAsync:@"Tier 2: VPS/SPS/PPS Bounds" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
        return [AVE2Probe probeVPSSPSPPSBounds:p];
    }];
}

- (void)runTier4 {
    if (self.running) return;
    [self runAsync:@"Tier 4: IOKit Direct" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
        return [AVE2Probe probeIOKitDirect:p];
    }];
}

- (void)runTier5 {
    if (self.running) return;
    [self runAsync:@"Tier 5: chroot(2)" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
        return [AVE2Probe probeChrootEntitlement:p];
    }];
}

- (void)confirmTier3 {
    if (self.running) return;
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"⚠ Kernel Panic Warning"
        message:@"Tier 3 encodes with AlphaLayerID=255. If the bug exists "
                @"on this firmware, your device WILL kernel panic 90-160 "
                @"seconds after the encode.\n\nYour device will reboot. "
                @"Check Analytics Data for the panic log afterward.\n\n"
                @"Are you sure?"
        preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel"
        style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Send It"
        style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [self runAsync:@"Tier 3: AlphaLayerID=255 Panic" block:^NSArray<ProbeResult *> *(ProbeProgressBlock p) {
            return [AVE2Probe probeAlphaLayerSentinel:p];
        }];
    }]];

    [self presentViewController:alert animated:YES completion:nil];
}

- (void)runAsync:(NSString *)label block:(NSArray<ProbeResult *> *(^)(ProbeProgressBlock))work {
    self.running = YES;
    [self setButtonsEnabled:NO];
    [self appendLog:[NSString stringWithFormat:@"\n━━━ %@ ━━━\n", label]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSArray<ProbeResult *> *results = work(^(ProbeResult *r) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self appendLog:[r description]];
            });
        });

        dispatch_async(dispatch_get_main_queue(), ^{
            [self.allResults addObjectsFromArray:results];

            // Summary
            int accepted = 0, rejected = 0, errors = 0;
            for (ProbeResult *r in results) {
                switch (r.status) {
                    case ProbeStatusAccepted: accepted++; break;
                    case ProbeStatusRejected: rejected++; break;
                    default: errors++; break;
                }
            }
            [self appendLog:[NSString stringWithFormat:
                @"━━━ Done: %d accepted, %d rejected, %d errors ━━━\n",
                accepted, rejected, errors]];

            self.running = NO;
            [self setButtonsEnabled:YES];
        });
    });
}

#pragma mark - Export

- (void)exportJSON {
    if (self.allResults.count == 0) {
        [self appendLog:@"\n[!] No results to export. Run a test first.\n"];
        return;
    }

    NSData *json = [AVE2Probe exportResultsAsJSON:self.allResults];
    if (!json) {
        [self appendLog:@"\n[!] JSON serialization failed.\n"];
        return;
    }

    NSString *path = [NSTemporaryDirectory()
        stringByAppendingPathComponent:@"ave2_research_results.json"];
    [json writeToFile:path atomically:YES];

    NSURL *url = [NSURL fileURLWithPath:path];
    self.docController = [UIDocumentInteractionController
        interactionControllerWithURL:url];
    self.docController.delegate = self;
    self.docController.UTI = @"public.json";

    UIView *btn = self.buttonStack.arrangedSubviews.lastObject;
    [self.docController presentOptionsMenuFromRect:btn.bounds
        inView:btn animated:YES];

    [self appendLog:[NSString stringWithFormat:
        @"\n[✓] Exported %lu results to JSON\n",
        (unsigned long)self.allResults.count]];
}

#pragma mark - Helpers

- (void)appendLog:(NSString *)text {
    self.logView.text = [self.logView.text stringByAppendingString:text];
    self.logView.text = [self.logView.text stringByAppendingString:@"\n"];
    // Auto-scroll
    if (self.logView.text.length > 0) {
        NSRange bottom = NSMakeRange(self.logView.text.length - 1, 1);
        [self.logView scrollRangeToVisible:bottom];
    }
}

- (void)setButtonsEnabled:(BOOL)enabled {
    for (UIView *v in self.buttonStack.arrangedSubviews) {
        if ([v isKindOfClass:[UIButton class]]) {
            ((UIButton *)v).enabled = enabled;
            v.alpha = enabled ? 1.0 : 0.4;
        }
    }
}

#pragma mark - UIDocumentInteractionControllerDelegate

- (UIViewController *)documentInteractionControllerViewControllerForPreview:
    (UIDocumentInteractionController *)controller {
    return self;
}

@end
