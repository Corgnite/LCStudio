// UIKit shell for DemoGame (built with -DGAME_UI): runs the same game classes on a timer so the
// LCStudio agent has a live, long-running guest app to probe. Offline, single-player only.
#import <UIKit/UIKit.h>

@interface Player : NSObject { @public int _health; float _vy; }
@property (nonatomic, strong) id weapon;
@property (nonatomic) long long coins;
- (void)tick:(float)dt;
- (BOOL)takeHit:(int)dmg;
@end
@interface Weapon : NSObject
@property (nonatomic) int ammo;
- (BOOL)consumeAmmo:(int)n;
- (int)damageAgainstArmor:(int)armor crit:(BOOL)crit;
@end

@interface DGViewController : UIViewController
@property (nonatomic, strong) Player *player;
@property (nonatomic, strong) UILabel *label;
@property (nonatomic) int frame;
@end

@implementation DGViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.label = [[UILabel alloc] initWithFrame:CGRectInset(self.view.bounds, 24, 120)];
    self.label.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.label.numberOfLines = 0;
    self.label.textColor = UIColor.greenColor;
    self.label.font = [UIFont monospacedSystemFontOfSize:20 weight:UIFontWeightSemibold];
    [self.view addSubview:self.label];
    self.player = [Player new];
    [NSTimer scheduledTimerWithTimeInterval:0.5 target:self selector:@selector(step) userInfo:nil repeats:YES];
    [self step];
}
- (void)step {
    Player *p = self.player;
    Weapon *w = p.weapon;
    self.frame++;
    [p tick:0.016f];
    if ([w consumeAmmo:1]) [p takeHit:[w damageAgainstArmor:4 crit:self.frame % 3 == 0]];
    else w.ammo = 30;                                   // reload
    [p performSelector:@selector(addCoins:) withObject:nil];   // arg ignored: shows up as 0 in traces
    if (p->_health <= 0) p->_health = 100;              // respawn
    NSString *ver = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    self.label.text = [NSString stringWithFormat:@"DemoGame %@\n\nHP     %d\nAmmo   %d\nCoins  %lld\nFrame  %d\n\n(LCStudio test target)",
                       ver, p->_health, w.ammo, p.coins, self.frame];
}
@end

@interface DGAppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
@implementation DGAppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [DGViewController new];
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(DGAppDelegate.class)); }
}
