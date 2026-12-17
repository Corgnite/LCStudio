// SPDX-License-Identifier: AGPL-3.0-or-later
// Bridge to DeezAgent (the in-app AI agent overlay). When DeezAgent is loaded in the same guest
// process, LCStudio registers its whole RPC surface as one DeezAgent tool ("lcstudio") plus a
// system-prompt section, so the on-device agent can inspect, trace, hook and call inside the game.
// DeezAgent is optional: everything is looked up with dlsym, nothing is linked.
#import "LCSAgent.h"
#import <dlfcn.h>

typedef void (*DIRegisterHostToolFn)(NSDictionary *spec, NSString *(^handler)(NSDictionary *input));
typedef void (*DISetHostPromptFn)(NSString *text);

static NSString *LCSClip(NSString *s, NSUInteger max) {
    if (s.length <= max) return s;
    return [[s substringToIndex:max] stringByAppendingFormat:@"\n… truncated (%lu more chars). Narrow the query (filter/limit) to see the rest.",
            (unsigned long)(s.length - max)];
}

static NSString *LCSMethodCatalog(void) {
    NSDictionary *help = LCSCallJSON(@"help", @{}, nil);
    NSMutableString *s = [NSMutableString string];
    for (NSString *k in [help.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        if ([k isEqual:@"auth"] || [k isEqual:@"help"]) continue;
        [s appendFormat:@"- %@ %@\n", k, help[k]];
    }
    return s;
}

static NSString *const kLCSPrompt =
@"LCStudio runtime probe (tool `lcstudio`): you are running INSIDE this app's process (a LiveContainer guest), so you can "
"read its own memory and ObjC runtime directly. Typical modding workflow:\n"
"1. `info` (version, code_sha256, jit) -> `classlist` {image:'main', filter} -> `methods`/`ivars`/`props` {class}.\n"
"2. Find the logic: `trace` {target:'-[Class sel:]'} then `trace_read` {since} to see live calls with args/return values; "
"`objc_trace_class` {class, filter} to trace a whole class; `instances` {class, keep:true} + `dump`/`getivar` {object:'$n'} to read state.\n"
"3. Change behaviour: `objc_hook` {method, action:'return', value} (no JIT needed), `setivar`, `call` {method, target, args}. "
"C functions: `hook` {target:addr|'sym:_name'} works without JIT only for calls through import tables (mode rebind); "
"code `patch` needs JIT (check `info.jit`). `unhook`/`unpatch` revert.\n"
"4. Addresses: 'main+0x1234', 'sym:_name', '0x…', '$n' handles. Use `disasm`/`read`/`scan` (masked AOB) for code; "
"never assume offsets from another build — check `fingerprint`.\n"
"Results are JSON; large lists are truncated, so pass filter/limit. LCStudio hooks last until the app quits; to keep a change, "
"save it as a DeezAgent JS tweak or tell the user to add it to their LCStudio hook table on the laptop "
"(`lcstudio hooks add`). Only modify offline/single-player behaviour; never help cheat in online multiplayer games.";

static BOOL LCSTryRegister(void) {
    DIRegisterHostToolFn reg = (DIRegisterHostToolFn)dlsym(RTLD_DEFAULT, "DIRegisterHostTool");
    if (!reg) return NO;
    NSString *desc = [NSString stringWithFormat:
        @"Call an LCStudio runtime-probe method inside this app (ObjC runtime, memory, AOB scan, disassembly, live call tracing, "
        "hooks without JIT, object calls, heap instances, build fingerprint). Input: {method, params}. Methods:\n%@", LCSMethodCatalog()];
    NSDictionary *spec = @{@"name": @"lcstudio", @"description": desc,
                           @"input_schema": @{@"type": @"object",
                                              @"properties": @{@"method": @{@"type": @"string", @"description": @"LCStudio method name, e.g. classlist, methods, trace, trace_read, objc_hook, call"},
                                                               @"params": @{@"type": @"object", @"description": @"method parameters (see the list)"}},
                                              @"required": @[@"method"]}};
    reg(spec, ^NSString *(NSDictionary *input) {
        NSString *m = [input[@"method"] isKindOfClass:NSString.class] ? input[@"method"] : @"";
        NSDictionary *p = [input[@"params"] isKindOfClass:NSDictionary.class] ? input[@"params"] : @{};
        NSError *e = nil;
        id r = LCSCallJSON(m, p, &e);
        if (e) return [NSString stringWithFormat:@"error %ld: %@", (long)e.code, e.localizedDescription];
        NSData *d = r ? [NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingPrettyPrinted | NSJSONWritingFragmentsAllowed error:nil] : nil;
        NSString *s = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"null";
        return LCSClip(s, 24000);
    });
    DISetHostPromptFn prompt = (DISetHostPromptFn)dlsym(RTLD_DEFAULT, "DISetHostPrompt");
    if (prompt) prompt(kLCSPrompt);
    NSLog(@"[LCStudio] registered the lcstudio tool with DeezAgent");
    return YES;
}

void LCSDeezAgentBridgeStart(void) {
    if (LCSTryRegister()) return;
    // DeezAgent may load after us (TweakLoader order); retry for 30 s
    __block int tries = 0;
    dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), NSEC_PER_SEC, NSEC_PER_SEC / 4);
    dispatch_source_set_event_handler(t, ^{
        if (LCSTryRegister() || ++tries >= 30) dispatch_source_cancel(t);
    });
    dispatch_resume(t);
}
