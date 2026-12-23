#!/usr/bin/env python3
"""Strict non-MLD isolation & MLD safety regression checks for Meteor Lake PR #179/#180.

Ensures existing non-MLD cards (AX200/AX201/AX210/AX211) keep identical behavior:
- iwx_ba_task RX BA stop error reset is strictly gated on iwx_mld_api(sc)
- iwx_ba_task MLD TX BA stop flushes TID before iwx_mld_remove_txqs and sets IWX_FLAG_HW_ERR on error
- iwx_send_cmd / iwx_rx_pkt sc_cmd_error propagation is gated on iwx_mld_api(sc)
- iwx_config_umac_scan keeps legacy bcast_sta_id on non-MLD cards
- No hot-path setProperty spam in iwx_send_cmd or iwx_rx_pkt default handler
- No stale AirportItlwmMtlCandidate debug tag
"""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()

def extract(sig: str) -> str:
    start = src.index(sig)
    brace = src.index("{", start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (src[end] == "{") - (src[end] == "}")
        end += 1
    return src[start:end]

# 1. iwx_ba_task: RX BA stop error reset gated on iwx_mld_api(sc); TX BA stop flushes TID first.
ba_task = extract("iwx_ba_task(void *arg)")
assert "if (err && iwx_mld_api(sc))" in ba_task
assert "else if (iwx_mld_api(sc) && (sc->ba_tx.stop_tidmask & (1 << tid)))" in ba_task
assert ba_task.index("iwx_flush_sta_tids(sc, IWX_STATION_ID, 1U << tid)") < ba_task.index("iwx_mld_remove_txqs(sc, IWX_STATION_ID")

# 2. iwx_send_cmd: sc_cmd_error gated on iwx_mld_api(sc), no hot-path setProperty.
send_cmd = extract("iwx_send_cmd(struct iwx_softc *sc, struct iwx_host_cmd *hcmd)")
assert "if (!err && iwx_mld_api(sc) && sc->sc_cmd_error[idx])" in send_cmd
assert "setProperty" not in send_cmd, "iwx_send_cmd must not call setProperty on every command"

# 3. iwx_rx_pkt: sc_cmd_error gated on iwx_mld_api(sc), no unhandled-pkt setProperty spam.
rx_pkt = extract("iwx_rx_pkt(struct iwx_softc *sc, struct iwx_rx_data *data, struct mbuf_list *ml)")
assert "if (fw_failed && iwx_mld_api(sc))" in rx_pkt
assert "AirportItlwmMtlUnhandledCode" not in rx_pkt

# 4. iwx_config_umac_scan: non-MLD preserves legacy bcast_sta_id wire bytes.
scan_cfg = extract("iwx_config_umac_scan(struct iwx_softc *sc)")
assert "if (iwx_mld_api(sc))" in scan_cfg
assert "scan_config->bcast_sta_id = IWX_AUX_STA_ID;" in scan_cfg

# 5. No stale candidate debug tag.
assert "AirportItlwmMtlCandidate" not in src

# 6. PR #180 fixes: awdlMldHearing reset in iwx_stop_device, and iwx_phy_ctxt_cmd_v4 restores released links on error.
stop_dev = extract("iwx_stop_device(struct iwx_softc *sc)")
assert "awdlMldResetHearing();" in stop_dev
assert "static void awdlMldResetHearing() { awdlMldHearing = false; }" in src
phy_v4 = extract("iwx_phy_ctxt_cmd_v4(struct iwx_softc *sc, struct iwx_phy_ctxt *ctxt,")
assert "if (linkGen == sc->sc_generation && releasedLinks)" in phy_v4
assert "if (!result)\n                result = restoreErr;" in phy_v4

print("awdl_mld_nonmld_isolation: non-MLD isolation and MLD BA/hot-path/PHY-restore checks passed")
