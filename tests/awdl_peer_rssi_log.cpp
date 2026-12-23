// Host checks for the per-sender action-frame RSSI record (AWDLPeerRssiLog.hpp). No radio.
#include <AWDLPeerRssiLog.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlAWDL;

int main() {
    const uint8_t phone[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    const uint8_t other[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    {
        PeerRssiLog log;
        log.note(phone, -71);
        log.note(phone, -60);
        log.note(other, -80);
        log.note(phone, -76);
        assert(log.used == 2 && log.overflow == 0);
        const auto &p = log.slots[0];
        assert(p.frames == 3 && p.last == -76 && p.min == -76 && p.max == -60);
        assert(log.mean(p) == -69);
        assert(p.atEdge == 2 && p.atDefault == 1);   // -71 and -60 reach -75; only -60 reaches -62
        const auto &o = log.slots[1];
        assert(o.frames == 1 && o.atEdge == 0 && o.atDefault == 0 && log.mean(o) == -80);
    }
    {
        PeerRssiLog log;
        uint8_t a[6] = {};
        for (uint8_t i = 0; i < 5; ++i) {
            a[5] = i;
            log.note(a, -50);
        }
        assert(log.used == PeerRssiLog::kSlots && log.overflow == 1);
        a[5] = 0;
        log.note(a, -75);                              // a known sender still counts when full
        assert(log.slots[0].frames == 2 && log.slots[0].atEdge == 2 && log.slots[0].atDefault == 1);
    }
    {
        PeerRssiLog log;
        assert(log.mean(log.slots[0]) == 0);
    }
    puts("AWDL per-sender action-frame RSSI record: passed (host only)");
}
