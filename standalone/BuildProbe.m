#import <Foundation/Foundation.h>
#import <stdint.h>

NSString *BuildProbeMessage(void) {
    return @"BuildProbe v1 loaded. This app calls its own linked dynamic framework.";
}

uint32_t BuildProbeIncrement(uint32_t value) {
    return value == UINT32_MAX ? 0 : value + 1;
}
