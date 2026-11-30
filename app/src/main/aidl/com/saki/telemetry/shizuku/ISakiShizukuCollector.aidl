package com.saki.telemetry.shizuku;

import android.os.Bundle;

/**
 * Minimal stateless read-only Stage 2 Shizuku UID 2000 Binder contract.
 *
 * Security invariants:
 * - No String path or arbitrary shell command arguments are ever accepted over IPC.
 * - Tables are selected strictly by integer bitmask (FLAG_TCP, FLAG_TCP6, FLAG_UDP, FLAG_UDP6).
 * - Snapshot payloads are strictly bounded below Android's 1 MB Binder buffer (<= 128 KB).
 */
interface ISakiShizukuCollector {
    /**
     * Handshake returning uid, pid, and readable /proc/net table bitmask so OEM SELinux
     * variations degrade cleanly without uncaught exceptions.
     */
    Bundle getCapabilities() = 1;

    /**
     * Bounded single-shot read of allowlisted /proc/net/{tcp,tcp6,udp,udp6} socket tables.
     */
    Bundle readSocketSnapshot(int tableMask, int maxRowsPerTable) = 2;

    /**
     * Shizuku UserService teardown transaction (USER_SERVICE_TRANSACTION_destroy = 16777114).
     */
    void destroy() = 16777114;
}
