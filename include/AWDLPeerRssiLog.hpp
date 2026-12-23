#pragma once
#include <stddef.h>
#include <stdint.h>

namespace ItlAWDL {
// Per-sender record of the RSSI the driver hands to IO80211 with each AWDL action frame
// (metadata +0x2c). IO80211AWDLPeer::isPeerRoutable (22H730) needs a smoothed RSSI of at
// least the edge threshold (ivars +0x2748) + 3 and two action frames before it marks a peer
// routable: -75 with the -78 edge macOS sets, -62 with the -65 default. This shows which
// side of those lines each sender's frames fall on. Diagnostic only; it changes nothing.
struct PeerRssiLog {
    static constexpr unsigned kSlots = 4;
    static constexpr int32_t kEdgeRoutable = -75;      // -78 + 3
    static constexpr int32_t kDefaultRoutable = -62;   // -65 + 3
    struct Slot {
        uint8_t addr[6];
        uint32_t frames;
        int32_t last, min, max;
        int64_t sum;
        uint32_t atEdge, atDefault;   // frames at or above kEdgeRoutable / kDefaultRoutable
    };
    Slot slots[kSlots] = {};
    unsigned used = 0;
    uint32_t overflow = 0;            // frames from a fifth sender while all slots are taken

    void note(const uint8_t *addr, int32_t rssi) {
        Slot *s = nullptr;
        for (unsigned i = 0; i < used && !s; ++i) {
            bool same = true;
            for (unsigned b = 0; b < 6; ++b)
                same = same && slots[i].addr[b] == addr[b];
            if (same)
                s = &slots[i];
        }
        if (!s) {
            if (used == kSlots) {
                ++overflow;
                return;
            }
            s = &slots[used++];
            for (unsigned b = 0; b < 6; ++b)
                s->addr[b] = addr[b];
            s->min = s->max = rssi;
        }
        ++s->frames;
        s->last = rssi;
        s->sum += rssi;
        if (rssi < s->min) s->min = rssi;
        if (rssi > s->max) s->max = rssi;
        if (rssi >= kEdgeRoutable) ++s->atEdge;
        if (rssi >= kDefaultRoutable) ++s->atDefault;
    }
    int32_t mean(const Slot &s) const {
        return s.frames ? static_cast<int32_t>(s.sum / static_cast<int64_t>(s.frames)) : 0;
    }
};
} // namespace ItlAWDL
