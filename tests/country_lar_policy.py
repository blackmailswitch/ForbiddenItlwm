"""Verify plain Intel LAR policy (#149), beacon hint preservation, and scheduler channel substitution."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()

# Source pins: no firmware host-country override or test-mode source 9 remains.
for forbidden in (
    "IWX_MCC_SOURCE_MCC_API",
    "0xDEADBEE1",
    "iwx_mcc_apply_host_country",
    "ItlwmCountryOverride",
    "mccHostCountry",
    "mccUserCountry",
    "itlMccScheduleApply",
    "itlMccNoteMacOSCountry",
):
    assert forbidden not in source, f"unexpected leftover reference in ItlIwx.cpp: {forbidden}"

airport_source = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
assert "itlMccNoteMacOSCountry" not in airport_source, "setCOUNTRY_CODE must not forward to firmware"


def extract_function(signature):
    start = source.index(signature)
    return source[start:source.index("\n}\n", start) + 3]


unii_fn = extract_function("static inline unsigned awdlCoexUnii(")
noir_fn = extract_function("static inline bool awdlCoexNoIr(")

program = r'''
#include <cassert>
#include <cstdint>
#include <AWDLChannelMix.hpp>

#define IEEE80211_CHAN_MAX 255
#define IEEE80211_CHAN_PASSIVE 0x0002
#define IEEE80211_S_RUN 4

struct ieee80211_channel { unsigned ic_freq = 0, ic_flags = 0; };
#define IEEE80211_CHAN_ANYC reinterpret_cast<ieee80211_channel *>(-1)
struct ieee80211_node { ieee80211_channel *ni_chan = nullptr; };
struct ieee80211com {
    int ic_state = IEEE80211_S_RUN;
    ieee80211_node *ic_bss = nullptr;
    ieee80211_channel ic_channels[256] = {};
    uint8_t ic_beacon_hint[256] = {};
};
static bool isset(const uint8_t *set, unsigned ch) { return set[ch] != 0; }
static unsigned ieee80211_chan2ieee(ieee80211com *ic, ieee80211_channel *c) { return unsigned(c - ic->ic_channels); }

static bool awdlCoexIrConcurrentOff;
static uint8_t awdlCoexIrConcurrent[256];
static uint32_t awdlCoexIrConcurrentUsed;
''' + unii_fn + "\n" + noir_fn + r'''

int main() {
    ieee80211com ic{};
    ic.ic_channels[44].ic_freq = 5220;
    ic.ic_channels[44].ic_flags = IEEE80211_CHAN_PASSIVE;
    ic.ic_channels[149].ic_freq = 5745;
    ic.ic_channels[149].ic_flags = IEEE80211_CHAN_PASSIVE;

    // 1. Without beacon hint or IR-concurrent, passive channels are blocked.
    assert(awdlCoexNoIr(&ic, 44));
    assert(awdlCoexNoIr(&ic, 149));

    // 2. Beacon hint lifts passive on non-DFS channel 44 while leaving 149 blocked.
    ic.ic_beacon_hint[44] = 1;
    assert(!awdlCoexNoIr(&ic, 44));
    assert(awdlCoexNoIr(&ic, 149));

    // 3. Channel substitution (#122): macOS wants unusable 149 while listener/peer use 44.
    ItlAWDL::PlanSubstitution subst{};
    assert(ItlAWDL::substitutionUpdate(subst, true, 149, false, 44, true, 1000000ULL, 10000000ULL));
    assert(subst.from == 149 && subst.to == 44 && subst.starts == 1);
    uint8_t plan[16] = {6, 149, 149, 149, 149, 149, 0, 0, 6, 149, 149, 149, 149, 149, 0, 0};
    assert(ItlAWDL::substitutePlan(plan, subst, 44));
    assert(plan[0] == 6 && plan[1] == 44 && plan[9] == 44);
    return 0;
}
'''

with tempfile.TemporaryDirectory() as directory:
    cpp = Path(directory) / "country_lar_policy.cpp"
    cpp.write_text(program)
    binary = Path(directory) / "country_lar_policy"
    subprocess.run([
        "xcrun", "clang++", "-std=c++17", "-I" + str(root / "include"),
        "-fsanitize=address,undefined", str(cpp), "-o", str(binary),
    ], check=True)
    subprocess.run([str(binary)], check=True)
print("plain LAR policy, beacon hints, and channel substitution: passed")
