#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <stdint.h>

extern NSString *BuildProbeMessage(void);
extern uint32_t BuildProbeIncrement(uint32_t value);

@interface LabViewController : UIViewController
@property(nonatomic, strong) UILabel *counterLabel;
@property(nonatomic) uint32_t count;
@end

@implementation LabViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    UILabel *heading = [UILabel new];
    heading.text = @"Build Lab";
    heading.font = [UIFont preferredFontForTextStyle:UIFontTextStyleLargeTitle];
    heading.adjustsFontForContentSizeCategory = YES;

    UILabel *status = [UILabel new];
    status.text = BuildProbeMessage();
    status.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    status.textColor = UIColor.secondaryLabelColor;
    status.numberOfLines = 0;
    status.adjustsFontForContentSizeCategory = YES;

    self.counterLabel = [UILabel new];
    self.counterLabel.text = @"Library calls: 0";
    self.counterLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    self.counterLabel.adjustsFontForContentSizeCategory = YES;

    UIButtonConfiguration *config = [UIButtonConfiguration filledButtonConfiguration];
    config.title = @"Test library";
    config.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    UIButton *button = [UIButton buttonWithConfiguration:config primaryAction:nil];
    [button addTarget:self action:@selector(testLibrary) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[heading, status, self.counterLabel, button]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 20;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
        [stack.centerYAnchor constraintEqualToAnchor:safe.centerYAnchor],
        [stack.topAnchor constraintGreaterThanOrEqualToAnchor:safe.topAnchor constant:16],
        [stack.bottomAnchor constraintLessThanOrEqualToAnchor:safe.bottomAnchor constant:-16]
    ]];
}
- (void)testLibrary {
    self.count = BuildProbeIncrement(self.count);
    self.counterLabel.text = [NSString stringWithFormat:@"Library calls: %u", self.count];
}
@end

@interface LabSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation LabSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [LabViewController new];
    [self.window makeKeyAndVisible];
}
@end

@interface LabAppDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation LabAppDelegate
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(LabAppDelegate.class));
    }
}
