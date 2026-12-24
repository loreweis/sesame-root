package com.sesame.app.shizuku;

import android.os.ParcelFileDescriptor;
import com.sesame.app.shizuku.IGhostlockCallback;
import com.sesame.app.shizuku.IGhostlockStatusCallback;

interface IGhostlockUserService {
    void destroy() = 16777114;
    /* `targets` is the app's handoff plan: the feasible managers in attempt
     * order, one `HandoffWire` line each (kind|package|origin|kmi). The
     * service stages from each origin — it never re-decides. */
    void runExploit(boolean safeMode, boolean anchorTrusted, in byte[] profileBlob, @nullable String debugDir, in String[] targets, IGhostlockCallback callback, IGhostlockStatusCallback statusCallback) = 2;

    /* Crash evidence: the shell can read the boot-reason properties and the
     * pstore nodes that an app cannot. The pstore names are a fixed allowlist
     * inside the service; the app only ever asks for those. */
    String[] readBootFacts() = 3;
    @nullable ParcelFileDescriptor openPstore(String name) = 4;

    /* The previous boot's kernel console as system_server saved it in DropBox
     * (SYSTEM_LAST_KMSG). DropBox is readable by shell where pstore is not.
     * Writes the entry text into `sink`; returns the bytes written, 0 when the
     * tag exists but the entry is empty, and -1 when the tag is absent. */
    long writeDropboxLastKmsg(in ParcelFileDescriptor sink) = 5;

    /* Generates a fresh system bug report with the on-device `bugreportz`
     * command and streams the resulting zip into `sink`. Returns immediately;
     * the service runs the generation on a thread and closes the sink when
     * done (EOF for the reader), so the app can import the report as it
     * arrives. Shell may run bugreportz; it may not read the shell app's
     * bugreports directory, which is why the service streams it. */
    void startBugreport(in ParcelFileDescriptor sink) = 6;

    /* The timer route (CVE-2026-98260): stage the tool and the canonical
     * profile document, run it as shell, and stream its log. The tool parks
     * on success and on several failures, so the service reports a verdict
     * from the log markers and never kills the process. `vrTagClear` is the
     * user's vr.ko tag-clear choice (auto/on/off), passed to the tool as
     * --vr-tag-clear; it applies the same preference the native backend
     * reads from GHOSTLOCK_VRKO_TAG_CLEAR. */
    void runTimer(in String profileJson, in String mode, in String[] targets,
                  in String vrTagClear, IGhostlockCallback callback) = 7;

    /* The post-W1 carrier-node selection answer; the service writes the
     * protocol line into the running native process's stdin. */
    void sendCarrierSelection(boolean auto, String first, String second) = 8;

    /* Pre-flight probe for the KDP runtime-slide leak
     * (docs/analysis/phys-slide-oracle-plan.md): verifies the shell domain can
     * read one per-CPU raw trace buffer and write the kmem event trigger and
     * tracing_on, restoring the event/tracing state. Returns "ok" or a
     * one-line diagnostic. */
    String probeTracefs() = 9;
}
