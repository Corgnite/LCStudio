// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#import <Foundation/Foundation.h>
#include "lcs_native.h"

#define LCS_AGENT_VERSION "1.0.0"

// JSON-RPC error codes
enum {
    LCSErrParse = -32700, LCSErrInvalid = -32600, LCSErrNoMethod = -32601, LCSErrParams = -32602,
    LCSErrInternal = -32603, LCSErrAuth = -32001, LCSErrNotFound = -32004, LCSErrDenied = -32005,
    LCSErrNeedsJIT = -32010, LCSErrTimeout = -32011, LCSErrException = -32012, LCSErrMemory = -32013,
};

@class LCSConn;
typedef id (^LCSHandler)(NSDictionary *p, LCSConn *conn, NSError **err);

@interface LCSConn : NSObject
@property (nonatomic) int fd;
@property (nonatomic) BOOL authed;
@property (nonatomic) BOOL stream;
@property (nonatomic, copy) NSString *peer;
- (void)send:(NSDictionary *)msg;
@end

#ifdef __cplusplus
extern "C" {
#endif
void LCSRegister(NSString *name, NSString *usage, BOOL mainThreadDefault, LCSHandler h);
NSError *LCSError(NSInteger code, NSString *fmt, ...) NS_FORMAT_FUNCTION(2, 3);
#define LCSFail(code, ...) do { if (err) *err = LCSError(code, __VA_ARGS__); return nil; } while (0)

NSString *LCSHex(uint64_t v);
// accepts 1234, "0x1a2b", "main+0x10", "UnityFramework+0x10", "sym:_name"
BOOL LCSParseAddr(id v, uint64_t *out, NSError **err);
NSDictionary *LCSAddrInfo(uint64_t addr);          // {image, rva, symbol?}
NSArray<NSDictionary *> *LCSImages(void);          // [{index, name, path, base, slide}]
BOOL LCSImageNamed(NSString *name, lcs_image_info *out);   // "main" = guest executable
BOOL LCSImageContaining(uint64_t addr, lcs_image_info *out, NSString **name);
NSString *LCSDataDir(void);                        // Documents/LCStudio
id LCSConfigValue(NSString *key);
void LCSRecordEvent(NSMutableDictionary *ev);      // adds seq/time, logs, streams to subscribers
void LCSBroadcast(NSDictionary *event, BOOL onlyStreaming);

// in-process call (no socket/auth): returns the JSON result or nil + *err
id LCSCallJSON(NSString *method, NSDictionary *params, NSError **err);
// LCSDeezAgent.m: register LCStudio as a DeezAgent tool when DeezAgent is loaded
void LCSDeezAgentBridgeStart(void);

// LCSObjC.m
void LCSRegisterObjCMethods(void);
id LCSBoxValue(const char *type, const void *buf, BOOL describe);
BOOL LCSUnboxValue(id json, const char *type, void *buf, size_t bufSize, NSMutableArray *keep, NSError **err);
id LCSObjectFrom(id v, NSError **err);             // "$3" | "0x…" | {"class": "Name"}
NSArray<NSDictionary *> *LCSObjCHookList(void);
BOOL LCSObjCUnhook(NSString *hid, NSError **err);
#ifdef __cplusplus
}
#endif
