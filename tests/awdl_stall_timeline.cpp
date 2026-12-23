// Host checks for the per-second AWDL data-path timeline (AWDLStallTimeline.hpp). No radio.
#include <AWDLStallTimeline.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlAWDL;
using T = StallTimeline;

static uint32_t c[T::kCounters];
static uint32_t s[T::kStates];

static bool step(T &t, uint32_t second, uint32_t tx, uint32_t rx) {
    c[T::kTx] += tx;
    c[T::kRx] += rx;
    c[T::kSessions] += 2;
    s[T::kQueued] = tx ? 5 : 0;
    return t.tick(second, c, s);
}

int main() {
    {   // first sample only primes; deltas after that, uint32 wrap included
        T t;
        c[T::kTxOk] = 0xfffffff0u;
        assert(!step(t, 100, 0, 0) && t.filled == 0);
        c[T::kTxOk] += 0x20;   // wraps
        assert(!step(t, 101, 10, 20) && t.filled == 1);
        const auto &e = t.newest(0);
        assert(e.second == 101 && e.delta[T::kTx] == 10 && e.delta[T::kRx] == 20);
        assert(e.delta[T::kTxOk] == 0x20 && e.delta[T::kSessions] == 2 && e.state[T::kQueued] == 5);
    }
    {   // busy, then quiet: one capture kCaptureAfter seconds after the first quiet second
        T t;
        uint32_t sec = 1000;
        step(t, sec++, 0, 0);
        for (int i = 0; i < 10; ++i)
            assert(!step(t, sec++, 300, 900));
        const uint32_t stall = sec;
        assert(!step(t, sec++, 1, 0));   // quiet: capture pending
        for (unsigned i = 1; i < T::kCaptureAfter; ++i)
            assert(!step(t, sec++, 0, 0));
        assert(step(t, sec++, 0, 0));
        assert(t.stalls == 1);
        const auto &cap = t.captures[0];
        assert(cap.stalledAt == stall && cap.count == 15);
        assert(cap.entries[0].second == 1001 && cap.entries[cap.count - 1].second == sec - 1);
        assert(cap.entries[9].delta[T::kTx] == 300 && cap.entries[10].delta[T::kTx] == 1);
        // still quiet: no second capture until traffic is busy again
        for (int i = 0; i < 20; ++i)
            assert(!step(t, sec++, 0, 0));
        assert(t.stalls == 1);
    }
    {   // a quiet second long after the last busy one doesn't count; slow traffic isn't a stall
        T t;
        uint32_t sec = 5;
        step(t, sec++, 0, 0);
        step(t, sec++, 500, 0);
        for (unsigned i = 0; i < T::kBusyWindow; ++i)
            step(t, sec++, 50, 0);   // neither busy nor quiet
        for (int i = 0; i < 10; ++i)
            assert(!step(t, sec++, 0, 0));
        assert(t.stalls == 0);
    }
    {   // the ring keeps kLen seconds; captures rotate over kCaptures slots
        T t;
        uint32_t sec = 1;
        step(t, sec++, 0, 0);
        for (unsigned round = 0; round < T::kCaptures + 1; ++round) {
            for (int i = 0; i < 30; ++i)
                step(t, sec++, 200, 0);
            for (unsigned i = 0; i <= T::kCaptureAfter + 2; ++i)
                step(t, sec++, 0, 0);
        }
        assert(t.filled == T::kLen && t.stalls == T::kCaptures + 1);
        assert(t.nextCapture == 1 && t.captures[0].count == T::kCaptureLen);
        assert(t.captures[0].stalledAt > t.captures[2].stalledAt);   // slot 0 was reused by the 4th
        assert(t.newest(0).second == sec - 1 && t.newest(T::kLen - 1).second == sec - T::kLen);
    }
    printf("awdl_stall_timeline passed\n");
    return 0;
}
