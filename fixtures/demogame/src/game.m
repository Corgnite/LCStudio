// DemoGame — tiny offline single-player "game" used as LCStudio's test/demo target.
// Built twice (GAME_V1 / GAME_V2) to simulate an App Store update.
#import <Foundation/Foundation.h>
#include <stdlib.h>
#include <math.h>

#define NOINLINE __attribute__((noinline, used))

#ifdef GAME_V2
// v2 adds new code in front of everything, shifting every address.
@interface Telemetry : NSObject
+ (void)ping:(NSString *)event;
@end
@implementation Telemetry
+ (void)ping:(NSString *)event { if (arc4random_uniform(1000) == 7) NSLog(@"telemetry %@", event); }
@end
NOINLINE static int season_multiplier(int day) { return day % 7 == 0 ? 2 : 1; }
#endif

// ---- C functions (static -> no symbols after strip; must be found by signature) ----
NOINLINE static int compute_damage(int base, int armor, int crit) {
    int d = base * (crit ? 3 : 1) - armor / 2;
    if (d < 1) d = 1;
    if (d > 9999) d = 9999;
    return d;
}

NOINLINE static float apply_gravity(float vy, float dt) {
#ifdef GAME_V2
    if (dt > 0.1f) dt = 0.1f;            // v2: clamp added -> body changed, old signature breaks
#endif
    float g = -9.81f * dt;
    if (arc4random_uniform(100000) == 42) NSLog(@"gravity tick %f", g);
    return fmaxf(vy + g, -55.0f);
}

// exported C symbol; renamed in v2 with the same body
#ifdef GAME_V2
NOINLINE int game_build_version(void) { return 0x0102; }
#else
NOINLINE int game_version(void) { return 0x0102; }
#endif

// ---- ObjC ----
@interface Weapon : NSObject
@property (nonatomic) int ammo;
@property (nonatomic, copy) NSString *name;
- (BOOL)consumeAmmo:(int)n;
- (int)damageAgainstArmor:(int)armor crit:(BOOL)crit;
@end

@implementation Weapon
- (BOOL)consumeAmmo:(int)n {
    if (self.ammo < n) return NO;
    self.ammo -= n;
    return YES;
}
- (int)damageAgainstArmor:(int)armor crit:(BOOL)crit { return compute_damage(12, armor, crit); }
@end

@interface Player : NSObject {
@public
    int _health;
    float _vy;
}
@property (nonatomic, strong) Weapon *weapon;
@property (nonatomic) long long coins;
#ifdef GAME_V2
- (void)addCoins:(long long)c;           // v2: int -> long long (prototype change)
#else
- (void)addCoins:(int)c;
- (int)legacyBonus;                       // removed in v2
#endif
- (void)tick:(float)dt;
- (BOOL)takeHit:(int)dmg;
@end

@implementation Player
- (instancetype)init {
    if ((self = [super init])) { _health = 100; _weapon = [Weapon new]; _weapon.ammo = 30; _weapon.name = @"Blaster"; }
    return self;
}
#ifdef GAME_V2
- (void)addCoins:(long long)c { self.coins += c * season_multiplier((int)time(NULL) / 86400); [Telemetry ping:@"coins"]; }
#else
- (void)addCoins:(int)c { self.coins += c; }
- (int)legacyBonus { return 5; }
#endif
- (void)tick:(float)dt { _vy = apply_gravity(_vy, dt); }
- (BOOL)takeHit:(int)dmg {
    _health -= dmg;
    if (_health <= 0) { NSLog(@"player died"); _health = 0; return YES; }
    return NO;
}
@end

#ifndef GAME_UI
int main(int argc, char **argv) {
    @autoreleasepool {
        Player *p = [Player new];
        for (int i = 0; i < 10; i++) {
            [p tick:0.016f];
            if ([p.weapon consumeAmmo:1]) [p takeHit:[p.weapon damageAgainstArmor:4 crit:i % 3 == 0]];
            [p addCoins:3];
        }
        NSLog(@"hp=%d coins=%lld v=%x", p->_health, p.coins,
#ifdef GAME_V2
              game_build_version()
#else
              game_version()
#endif
        );
    }
    return 0;
}
#endif
