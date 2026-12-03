/*
 * ldb.Boot -- the action provider this project serves into a `blues` JVM.
 *
 * WHY THIS FILE EXISTS
 *
 * `blues.jar` is a server: it emulates the BD-J platform and waits to be told
 * what to do. The telling is done by an *action provider* -- a class with a
 * static `getAction(String)` that hands back a `blues.Action` -- which the host
 * names in command 5 and which `blues.Container.findAction` loads through the
 * `ClientClassLoader`. That loader asks the HOST for any class the jar does not
 * contain, so this file never has to be on the JVM's classpath: the Rust side
 * reads the compiled bytes and answers the request with them.
 *
 * MakeMKV's own provider is `com.makemkv.Runtime`, inside an obfuscated jar
 * embedded in `makemkvcon`. This is an independent one, written from the
 * documented contract in blues.jar's own GPLv2 sources -- see
 * docs/BDJ-SANDBOX.md and docs/BD-NAVIGATION.md.
 *
 * Compiled against blues.jar. It targets Java 8 bytecode deliberately: the JVM
 * that runs it is whatever the operator has, and blues itself is Java-5-era.
 *
 * Copyright (C) 2026 the openldb project. GPLv2 or later, matching blues.
 */
package ldb;

import blues.Action;
import blues.Blob;
import blues.Container;
import blues.Log;
import blues.libbluray.LB;
import control.LazyFreak;
import control.Freak;
import control.Room;
import impl.java.io.BluesFileSystem;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import org.videolan.Libbluray;
import org.videolan.TitleInfo;

public class Boot {

    /** Bumped whenever the actions below change shape, so the host can check. */
    public static final int VERSION = 1;

    /**
     * The contract `blues.Container.findAction` calls: an action name, or null
     * when this provider does not implement it. Returning null is not an error
     * -- the container reports it as a `NullPointerException` from the invoke,
     * which is why every name is answered explicitly here.
     */
    public static Action getAction(final String name) {
        if ("hello".equals(name)) {
            return new Hello();
        }
        if ("open".equals(name)) {
            return new Open();
        }
        if ("titles".equals(name)) {
            return new Titles();
        }
        if ("play".equals(name)) {
            return new Play();
        }
        if ("scan".equals(name)) {
            return new Scan();
        }
        if ("object".equals(name)) {
            return new RunObject();
        }
        if ("dispatch".equals(name)) {
            return new Dispatch();
        }
        if ("explore".equals(name)) {
            return new Explore();
        }
        return null;
    }

    /**
     * The smoke test, and it is not a toy: an answer to this proves the whole
     * chain works -- the host served a class the jar does not have, the sandbox
     * loader defined it, the container found the action, ran it on its own
     * thread, and the response came back up the same queue the file reads use.
     * Everything else this provider will ever do rides on that chain.
     */
    static class Hello implements Action {
        public Blob action(Blob in) throws Exception {
            Blob out = new Blob(in.id);
            out.args = new int[] { VERSION };
            out.strings = new String[] {
                "ldb.Boot",
                System.getProperty("java.version", "?"),
                System.getProperty("java.vm.name", "?"),
                in.getString(0) == null ? "" : in.getString(0),
            };
            return out;
        }
    }

    /**
     * Every playlist selection the disc's code makes, in the order it makes
     * them, recorded through `control.Gate`.
     *
     * WHY THIS IS THE WHOLE POINT
     *
     * `blues.libbluray.LB.selectPlaylistN` is deliberately unimplemented: it
     * does not play anything, it fires PLAYLIST / PLAYITEM / MARK and then
     * END_OF_PLAYLIST ten milliseconds later, so a title's state machine runs
     * to completion in no time at all. Every one of those calls passes through
     * `control.Gate.callStaticBefore`, and `control.Room.addFreak` is how an
     * observer gets on that path. So the answer to "what does this BD-J title
     * play" is: run it, and write down the playlists it asks for.
     */
    public static class Watcher extends LazyFreak {
        public final List<int[]> selections = new ArrayList<int[]>();
        public final List<String> calls = new ArrayList<String>();

        /**
         * The title to REDIRECT the disc's own title jumps to, or -1 to leave
         * them alone.
         *
         * # Why an argument is rewritten rather than a button pressed
         *
         * Read out of MakeMKV's own freak (`com.makemkv.e`, embedded jar,
         * disassembled with javap): on `selectTitleN` it overwrites `pile[1]`
         * with the title it wants before letting the call proceed. `control.Gate`
         * hands a freak the MUTABLE `long[]` of arguments, so an observer can
         * steer the disc's navigation without simulating a remote control at all
         * -- the disc thinks it decided to go there.
         */
        public int forceTitle = -1;

        /** Set once an Xlet has started; MakeMKV gates redirection on this. */
        public String startedXlet = null;

        /**
         * Static calls carry the playlist selection; INSTANCE calls carry the
         * Xlet lifecycle, which `org.videolan.BDJAppProxy` reports through the
         * same Gate (`initXlet` / `startXlet` / `pauseXlet` / `destroyXlet`).
         *
         * Watching only the static half was why a title that never reached
         * `startXlet` was indistinguishable from one that ran and chose nothing:
         * both answered "no selections". THROW and CATCH are on for the same
         * reason -- a disc whose Xlet dies on an unimplemented platform call
         * should say so here rather than look idle.
         */
        public int controlFlags() {
            return Freak.CONTROL_STATIC_CALL_BEFORE | Freak.CONTROL_CALL_BEFORE
                 | Freak.CONTROL_THROW | Freak.CONTROL_CATCH;
        }

        @Override
        public void callBefore(Object object, Object[] pile, String owner, String name,
                               String desc, long hash) {
            note(owner + "." + name);
        }

        @Override
        public void callBefore(Object object, String owner, String name, String desc, long hash) {
            note(owner + "." + name);
            if ("startXlet".equals(name)) {
                startedXlet = owner;
            }
        }

        /**
         * PSR 4 -- the title currently playing. Asked of the platform's own
         * register file; -1 when the register cannot be read, which is reported
         * rather than silently turned into title 0.
         */
        static int currentTitle() {
            try {
                return impl.org.bluray.system.RegisterAccessImpl.getInstance().getPSR(4);
            } catch (Throwable e) {
                return -1;
            }
        }

        @Override
        public void reportThrow(Throwable x) {
            note("THROW " + x);
        }

        /** One record of a name, kept in first-seen order and never duplicated. */
        void note(String what) {
            synchronized (calls) {
                if (!calls.contains(what)) {
                    calls.add(what);
                }
            }
        }

        @Override
        public void callStaticBefore(long[] pile, String owner, String name, String desc, long hash) {
            note(owner + "." + name);
            // The signature is (nativePointer, playlist, playitem, playmark, time).
            synchronized (selections) {
                if ("selectPlaylistN".equals(name) && pile.length >= 4) {
                    // Tagged with the CURRENT title, read from PSR 4 exactly as
                    // MakeMKV's freak does. A playlist without the title it was
                    // chosen from is not an answer to "what does title N play".
                    selections.add(new int[] {
                        (int) pile[1], (int) pile[2], (int) pile[3], currentTitle() });
                }
                if ("selectTitleN".equals(name) && pile.length >= 2) {
                    selections.add(new int[] { -1, (int) pile[1], 0, currentTitle() });
                    if (forceTitle >= 0 && startedXlet != null) {
                        note("redirected title " + pile[1] + " -> " + forceTitle);
                        pile[1] = forceTitle;
                    }
                }
            }
        }
    }

    static Watcher watcher = null;
    static JailTransformer transformer = null;

    /**
     * Mount the disc, start libbluray's BD-J stack, and answer with the disc's
     * own title table.
     *
     * in.strings[0] = the path the JVM should see the disc at, e.g. /mnt/vfs
     * in.strings[1] = the prefix the HOST will receive with every request
     * in.args       = passed straight to LB.init (timeout, player profile, mode)
     * in.strings[2] = optional log sources: "all", or a comma-separated list of
     *                 the LOG_* names below. Absent means the platform stays
     *                 silent, which is what it does by default.
     */
    static class Open implements Action {
        public Blob action(Blob in) throws Exception {
            String mount = in.getString(0) == null ? "/mnt/vfs" : in.getString(0);
            String nativeRoot = in.getString(1) == null ? mount : in.getString(1);
            enableLogging(in.getString(2));

            BluesFileSystem fs = BluesFileSystem.getInstance();
            fs.addRemoteRoot(mount, nativeRoot);

            // The BD-J platform insists on somewhere to write: a persistent
            // store and a binding unit. Neither has anything to do with the
            // disc, so they go in the JVM's own temporary directory, as LOCAL
            // roots -- writes there must never reach the host.
            String tmp = Container.getTempDir();
            fs.addLocalRoot(tmp);

            Properties props = glue.java.lang.System.properties();
            // THE JAILED PROPERTY TABLE STARTS EMPTY.
            //
            // `glue.java.lang.System` holds `new Properties()` and nothing
            // fills it: populating it is the host driver's job, and MakeMKV's
            // own does it before anything else. Leaving it empty fails in a way
            // that reads like a bug in libbluray -- `jail.java.io.File`'s static
            // initialiser calls `getProperty("file.separator").charAt(0)` and
            // dies with a NullPointerException four frames below `LB.init`.
            //
            // These are the values a BD-J player is entitled to assume. They
            // describe the JAIL, not this machine: the disc's Java must not be
            // able to read the real user's home directory out of a property.
            setDefault(props, "file.separator", "/");
            setDefault(props, "path.separator", ":");
            setDefault(props, "line.separator", "\n");
            setDefault(props, "file.encoding", "UTF-8");
            setDefault(props, "user.dir", "/");
            setDefault(props, "user.home", tmp);
            setDefault(props, "user.name", "bdj");
            setDefault(props, "java.io.tmpdir", tmp);
            setDefault(props, "java.home", tmp);
            setDefault(props, "os.name", "Linux");
            setDefault(props, "os.arch", "x86");
            setDefault(props, "os.version", "1.0");
            // A BD-J player is a Java-ME/PBP 1.1 platform built on Java 1.4/5;
            // a disc that checks these expects that shape, not the host JVM's.
            setDefault(props, "java.version", "1.5.0");
            setDefault(props, "java.vendor", "openldb");
            setDefault(props, "java.vendor.url", "https://example.invalid/");
            setDefault(props, "java.class.version", "49.0");
            setDefault(props, "java.specification.version", "1.5");
            setDefault(props, "java.specification.name", "Java Platform API Specification");
            setDefault(props, "java.specification.vendor", "Oracle Corporation");
            setDefault(props, "java.vm.name", "blues");
            setDefault(props, "java.vm.version", "1.5");
            setDefault(props, "java.vm.vendor", "openldb");
            setDefault(props, "java.vm.specification.name", "Java Virtual Machine Specification");
            setDefault(props, "java.vm.specification.version", "1.0");
            setDefault(props, "java.vm.specification.vendor", "Oracle Corporation");
            setDefault(props, "java.class.path", "");
            props.setProperty("bluray.vfs.root", mount);
            props.setProperty("dvb.persistent.root", tmp + "/persistent");
            props.setProperty("bluray.bindingunit.root", tmp + "/buda");

            // THE TWO THINGS THE JAR DELIBERATELY LEAVES TO THE DRIVER.
            //
            // Neither has a caller anywhere in blues.jar: `Jail.setMap` and
            // `Container.addTransformer` exist to be called by the host, and
            // MakeMKV's native half calls both before it opens anything. Without
            // them the platform starts, reads the whole disc, loads its BDJO
            // table -- and then dies on the FIRST disc class, inside a `catch
            // (Throwable)` that turns the failure into `startTitle() == true`.
            // See ldb.JailMap and ldb.JailTransformer for what each one is.
            JailMap.install();
            if (Container.my().getTransformer("jail") == null) {
                transformer = new JailTransformer();
                Container.my().addTransformer("jail", transformer);
            }

            if (watcher == null) {
                watcher = new Watcher();
                Room.addFreak(watcher);
            }

            LB.init(in);

            return titleTable(in.id, "opened");
        }
    }

    /**
     * Point `blues.Log` at the JVM's real stdout and choose what it reports.
     *
     * WHY NOTHING IS LOGGED UNTIL A HOST DOES THIS
     *
     * `Log.log0` begins `if (null == out) return;` and no code in blues ever
     * assigns `out`: the log's destination is the DRIVER's decision, because the
     * driver is the only party that knows where its own diagnostics go. Until it
     * is set, the entire platform -- libbluray, the jail, the class loader, the
     * HDMV interpreter -- writes to nowhere. Combined with `Libbluray.startTitle`
     * swallowing every `Throwable`, a broken title reported success and said
     * nothing anywhere.
     *
     * The stream is the REAL `java.lang.System.out`, not the jailed one, so the
     * output leaves the process on a pipe the Rust host drains and prefixes.
     */
    static void enableLogging(String sources) {
        if (sources == null || sources.length() == 0) {
            return;
        }
        Log log = Log.getInstance();
        if (log == null) {
            return;
        }
        log.setOut(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true));
        if ("all".equalsIgnoreCase(sources)) {
            Log.enableAll();
            JailTransformer.verbose = true;
            return;
        }
        if (sources.toLowerCase().indexOf("jail") >= 0) {
            JailTransformer.verbose = true;
        }
        // Named sources, resolved through the class's own constants by
        // reflection: a name this build of blues does not have is reported
        // rather than silently ignored, and no table here can drift from it.
        for (String name : sources.split(",")) {
            String key = "LOG_" + name.trim().toUpperCase();
            try {
                Log.setEnabled(Log.class.getField(key).getInt(null), true);
            } catch (Exception e) {
                java.lang.System.out.println("ldb.Boot: no log source " + key);
            }
        }
    }

    /**
     * What every thread in the JVM is doing, one line each.
     *
     * # Why a thread dump is the right instrument here
     *
     * "The title started and selected nothing" has two completely different
     * causes -- the disc's code ran to a natural stop and is idle, or it is
     * BLOCKED on something the sandbox never provides -- and no amount of
     * waiting distinguishes them. A stack does. `Thread.getAllStackTraces` is
     * the cheapest possible answer and needs nothing injected into the disc.
     *
     * Frames from the JDK and from blues itself are dropped, because the
     * question is what the DISC is doing; a thread with nothing left after that
     * filter is reported by name and state only.
     */
    static List<String> dumpThreads(List<String> into) {
        try {
            java.util.Map<Thread, StackTraceElement[]> all = Thread.getAllStackTraces();
            for (java.util.Map.Entry<Thread, StackTraceElement[]> e : all.entrySet()) {
                Thread t = e.getKey();
                StackTraceElement[] frames = e.getValue();
                if (isPlatformThread(t, frames)) {
                    continue;
                }
                StringBuffer line = new StringBuffer();
                line.append("thread ").append(t.getName()).append(" [").append(t.getState()).append("]");
                int shown = 0;
                for (int i = 0; i < frames.length && shown < 6; i++) {
                    line.append(shown == 0 ? " at " : " <- ").append(frames[i]);
                    shown++;
                }
                into.add(line.toString());
            }
        } catch (Throwable e) {
            into.add("threads: FAILED to dump -- " + e);
        }
        return into;
    }

    /**
     * A thread this host started, or one with no disc code on it at all.
     *
     * Recognised by SHAPE rather than by a list of names: any thread whose stack
     * mentions a class the jail moved is a thread the disc is running on, and
     * any thread whose stack mentions none is not. That keeps working on a disc
     * whose threads are named differently.
     */
    static boolean isPlatformThread(Thread t, StackTraceElement[] frames) {
        String name = t.getName();
        if (name.startsWith("Reference Handler") || name.startsWith("Finalizer")
                || name.startsWith("Signal Dispatcher") || name.startsWith("Common-Cleaner")
                || name.startsWith("Notification Thread") || name.startsWith("process reaper")) {
            return true;
        }
        for (int i = 0; i < frames.length; i++) {
            if (frames[i].getClassName().startsWith("jail.")) {
                return false;
            }
        }
        return true;
    }

    /**
     * `org.videolan.AppProxy`'s states, by the names its own constants use.
     * `STARTED` is 0, so "already running" is NOT the falsy value and a test
     * like `if (state)` would have been exactly wrong.
     */
    static final int APP_STARTED = 0, APP_DESTROYED = 1, APP_NOT_LOADED = 2, APP_PAUSED = 3;

    static String appState(int state) {
        switch (state) {
            case APP_STARTED: return "started";
            case APP_DESTROYED: return "destroyed";
            case APP_NOT_LOADED: return "not loaded";
            case APP_PAUSED: return "paused";
            default: return "state " + state;
        }
    }

    /**
     * Start every application the title declares that is not already running,
     * and report what each one is.
     *
     * # Why this is not "let the disc decide"
     *
     * A BDJO can declare several applications and mark only some AUTOSTART. On
     * MY_OWN_PRIVATE_IDAHO the disc autostarts `TitleBoundXlet` and merely
     * INITIALISES `StandardMenuXlet`; both reach `startXlet` and then wait,
     * because on a real player the next event is a person pressing a button.
     *
     * MakeMKV does not wait for that. Read out of its own driver
     * (`com.makemkv.s`, embedded jar, javap): it takes
     * `BDJAppsDatabase.getAppsDatabase().getAppProxys()`, finds the proxy whose
     * `BDJClassLoader.getXletClass()` it wants, and calls `start()` on it when
     * the state is NOT_LOADED or PAUSED. So the host starts the applications
     * itself rather than hoping the disc's navigation gets round to them.
     *
     * Returns one line per application, which is a result even when none of them
     * needed starting -- "the title declares two applications, both already
     * running" and "the title declares none" must not look the same.
     */
    static List<String> startApplications(List<String> into) {
        try {
            Object db = org.videolan.BDJAppsDatabase.getAppsDatabase();
            if (!(db instanceof org.videolan.BDJAppsDatabase)) {
                into.add("apps: the platform returned no BD-J application database");
                return into;
            }
            org.videolan.BDJAppProxy[] apps = ((org.videolan.BDJAppsDatabase) db).getAppProxys();
            if (apps == null || apps.length == 0) {
                into.add("apps: this title declares no applications");
                return into;
            }
            for (int i = 0; i < apps.length; i++) {
                org.videolan.BDJAppProxy app = apps[i];
                String name = xletClassOf(app);
                int state = app.getState();
                if (state == APP_NOT_LOADED || state == APP_PAUSED) {
                    app.start();
                    into.add("apps: started " + name + " (was " + appState(state) + ")");
                } else {
                    into.add("apps: " + name + " is " + appState(state));
                }
            }
        } catch (Throwable e) {
            // Reported, never swallowed: a platform that cannot enumerate its
            // applications is a different fact from a title with none.
            into.add("apps: FAILED to enumerate -- " + e);
        }
        return into;
    }

    /** The Xlet class an application proxy runs, or a description of why not. */
    static String xletClassOf(org.videolan.BDJAppProxy app) {
        try {
            org.videolan.BDJXletContext ctx = app.getXletContext();
            Object loader = ctx == null ? null : ctx.getClassLoader();
            if (loader instanceof org.videolan.BDJClassLoader) {
                return ((org.videolan.BDJClassLoader) loader).getXletClass();
            }
            return "<no BD-J class loader>";
        } catch (Throwable e) {
            return "<unnamed: " + e + ">";
        }
    }

    /**
     * Walk EVERY title on the disc and record what each one plays.
     *
     * # Why this is the answer and "start title 1 and wait" was not
     *
     * A disc's titles are not one question, they are N questions, and the two
     * kinds are answered by completely different machinery:
     *
     * * an **HDMV** title is a program. `LB.selectTitleN` runs it --
     *   `play_title_hdmv` drives `hdmv.VM` to completion, and every
     *   `HDMV_EVENT_PLAY_PL` becomes a `Libbluray.selectPlaylist` call, which is
     *   `LB.selectPlaylistN`, which is where the freak is listening. So an HDMV
     *   title yields its playlists SYNCHRONOUSLY, in the time it takes the VM to
     *   run. No waiting, no events, no guessing.
     * * a **BD-J** title is an application. It has to be started and watched.
     *
     * `play_title_hdmv` is safe to drive because `LB.selectPlaylistN` is
     * deliberately unimplemented: it fires PLAYLIST / PLAYITEM / MARK and then
     * END_OF_PLAYLIST ten milliseconds later, so a title's whole navigation runs
     * in no time at all. A program that loops anyway is cut off by
     * `LB.stopTitleHDMV()` from the watchdog below -- that flag is checked at the
     * top of the VM's own loop, which is why it is the supported way out.
     *
     * in.args[0] = ms to let each BD-J title run   (0 -> 6000)
     * in.args[1] = ms before an HDMV title is cut off (0 -> 4000)
     */
    static class Scan implements Action {
        public Blob action(Blob in) throws Exception {
            int bdjMs = (in.args != null && in.args.length > 0 && in.args[0] > 0) ? in.args[0] : 6000;
            int hdmvMs = (in.args != null && in.args.length > 1 && in.args[1] > 0) ? in.args[1] : 4000;

            List<String> notes = new ArrayList<String>();
            List<int[]> rows = new ArrayList<int[]>();
            int total = Libbluray.numTitles();
            notes.add("the disc declares " + total + " title(s)");

            // 0 is the top menu and 0xffff is first playback; both are real
            // entries a player can select, and both are scanned.
            int[] order = new int[total + 2];
            order[0] = 0xffff;
            for (int i = 0; i <= total; i++) {
                order[i + 1] = i;
            }

            // -- PAGING, and why it is not optional ------------------------
            //
            // `Blob.writeExternal` refuses an args array larger than 249 ints:
            //
            //     maxbytes = 2 + 4 * args.length;
            //     if (maxbytes > 1000) throw new IOException();
            //
            // At four ints per selection that is 62 selections in a whole
            // answer. MEASURED on ALIEN, which declares 91 titles: the scan
            // completed, the answer did not fit, and the JVM died mid-write
            // with a bare IOException -- the host saw only a truncated stream.
            //
            // So the host asks for a RANGE and calls again. `from` is where to
            // start in the order array, `budget` is how many rows to gather
            // before returning; the answer says where to resume and how many
            // entries there are, so the host knows when it is done.
            int from = in.args.length > 2 ? in.args[2] : 0;
            // A page is bounded by TITLES, not only by rows.
            //
            // It was rows alone, and that made a page's DURATION unbounded: 60
            // rows of a disc that makes one selection per title is 60 titles,
            // each of which may wait the full per-title budget. MEASURED on
            // ALIEN at 20s per title -- one page ran 28 minutes, blew the whole
            // scan's deadline, and returned nothing at all, because a page that
            // does not come back cannot report the titles it already walked.
            //
            // Bounding by titles makes each call cost at most
            // `titles x per-title budget`, which the host can reason about, and
            // lets it print progress between pages instead of going silent for
            // half an hour.
            int titleBudget = in.args.length > 3 && in.args[3] > 0 ? in.args[3] : TITLE_BUDGET;
            // args[4] == 1 turns the grouping OFF (the exhaustive sweep).
            boolean group = !(in.args.length > 4 && in.args[4] == 1);
            // The grouping has to survive between PAGES, so it is static -- and
            // it is cleared when a scan restarts from the beginning, or a second
            // run of the command would answer from the first one's memory.
            if (from == 0) {
                byObject.clear();
                representative.clear();
            }
            int next = order.length;
            int walked = 0;

            for (int i = from; i < order.length; i++) {
                // Stop BEFORE a title when the page is full or its time is
                // used up. This is only one half of the limit: a title can add
                // several selections after this check, so the rows it makes
                // are capped again after it has run.
                if (walked >= titleBudget || rows.size() >= ROW_BUDGET) {
                    next = i;
                    break;
                }
                walked++;
                int title = order[i];
                TitleInfo ti;
                try {
                    ti = Libbluray.getTitleInfo(title);
                } catch (Throwable e) {
                    continue;
                }
                if (ti == null) {
                    continue;
                }
                int before = watcher == null ? 0 : watcher.selections.size();
                String kind = ti.isBdj() ? "BD-J " + ti.getBdjoName() : "HDMV #" + ti.getHdmvOID();

                // -- ONE RUN PER OBJECT, NOT PER TITLE -------------------------
                //
                // A title is a pointer to a program. MEASURED on ALIEN: 93
                // entries pointing at NINE distinct programs -- 84 of them at
                // the single BDJO `12345`. Starting that same Xlet 84 times to
                // watch it do the same thing is where the half hour went.
                //
                // A title whose program has already been run is answered from
                // that run instead. It is the same program, given the same
                // platform, with the same disc -- so the same rows, attributed
                // to this title. Anything else would be claiming that running
                // identical code twice can differ, which is a claim worth
                // needing evidence for.
                //
                // `--no-group` forces the exhaustive sweep, for the day that
                // evidence turns up.
                if (group) {
                    int[] seen = (int[]) byObject.get(kind);
                    if (seen != null) {
                        int dropped = addSelectionRows(rows, title, seen);
                        notes.add("title " + title + " (" + kind + "): same program as title "
                                  + representative.get(kind) + ", not run again");
                        if (dropped > 0) {
                            notes.add("title " + title + " (" + kind + "): " + dropped
                                      + " selection(s) DROPPED -- one answer holds " + ROW_BUDGET
                                      + " rows, so the page ends here");
                            next = i + 1;
                            break;
                        }
                        continue;
                    }
                }
                try {
                    if (ti.isBdj()) {
                        scanBdjTitle(title, bdjMs);
                    } else {
                        scanHdmvTitle(title, hdmvMs);
                    }
                } catch (Throwable e) {
                    notes.add("title " + title + " (" + kind + ") FAILED: " + e);
                }
                int[] mine;
                synchronized (watcher.selections) {
                    mine = new int[(watcher.selections.size() - before) * 3];
                    for (int j = before; j < watcher.selections.size(); j++) {
                        int[] sel = watcher.selections.get(j);
                        int at = (j - before) * 3;
                        mine[at] = sel[0];
                        mine[at + 1] = sel[1];
                        mine[at + 2] = sel[2];
                    }
                }
                // The title being SCANNED, not PSR 4: driving the VM directly
                // does not move the register, and a row that cannot say which
                // title it came from is not an answer.
                int dropped = addSelectionRows(rows, title, mine);
                int found = mine.length / 3;
                notes.add("title " + title + " (" + kind + "): " + found + " selection(s)");
                if (group) {
                    byObject.put(kind, mine);
                    representative.put(kind, new Integer(title));
                }
                if (dropped > 0) {
                    notes.add("title " + title + " (" + kind + "): " + dropped
                              + " selection(s) DROPPED -- one answer holds " + ROW_BUDGET
                              + " rows, so the page ends here");
                    next = i + 1;
                    break;
                }
            }

            Blob out = new Blob(in.id);
            out.args = pageArgs(rows, next, order.length);
            out.strings = notes.toArray(new String[notes.size()]);
            return out;
        }
    }

    /**
     * Run ONE HDMV movie object through the disc's own navigation VM, whether or
     * not any title reaches it.
     *
     * # Why an object and not a title
     *
     * MEASURED on MY_OWN_PRIVATE_IDAHO: all seven HDMV titles bind movie object
     * **0**, which plays nothing, and the object that plays the disc's 22
     * playlists is object **3**, which NO title in `index.bdmv` reaches. That is
     * not a broken disc, it is the obfuscation: the navigation is reachable only
     * from code -- a BD-J application calling `selectTitle`, or an IG button --
     * so `Libbluray.startTitle` can never get there and neither can a player's
     * title menu.
     *
     * `LB.play_title_hdmv` is not usable here because it starts from a TITLE and
     * refuses a BD-J one. But the VM underneath it is public, and this is the
     * same loop `play_title_hdmv` runs, minus the title lookup: select the
     * object, run, drain events, resume. Every `HDMV_EVENT_PLAY_PL` is a
     * playlist the disc's own program chose.
     *
     * This is the dynamic counterpart of `ldb_disc::mobj`'s static resolution,
     * and the two are worth disagreeing loudly: the static reader propagates
     * constants within a basic block, while this actually EXECUTES, so a
     * playlist chosen through a register the static pass could not follow shows
     * up here and nowhere else.
     *
     * # The dispatcher, and why a cold run finds nothing
     *
     * MEASURED: object 3 run cold stops after TWO steps with no playlist. It is
     * not a list of `PLAY_PL 00001` instructions -- it is a DISPATCHER. Its play
     * instructions read a general-purpose register (`PLAY_PL r4075` on this
     * disc), so the playlist is a parameter the BD-J application sets before
     * jumping in. Cold, the register is 0, the dispatcher's compares all fail
     * and it falls straight out.
     *
     * So the register is set here and the object run once per candidate value.
     * That turns "what can this disc play" from a question about Java into an
     * enumeration: every value the dispatcher accepts yields the playlist it was
     * meant to reach, out of the disc's own program, with no Xlet involved.
     *
     * in.args[0] = the movie object id
     * in.args[1] = ms before the program is cut off (0 -> 8000)
     * in.args[2] = stop after this many playlists (0 -> 512), so a program that
     *              loops forever still returns everything it found
     * in.args[3] = a GPR to set before running, or -1 for none
     * in.args[4] = the value to set it to
     */
    static class RunObject implements Action {
        public Blob action(Blob in) throws Exception {
            int objectId = (in.args != null && in.args.length > 0) ? in.args[0] : 0;
            int budgetMs = (in.args != null && in.args.length > 1 && in.args[1] > 0) ? in.args[1] : 8000;
            int cap = (in.args != null && in.args.length > 2 && in.args[2] > 0) ? in.args[2] : 512;

            int gpr = (in.args != null && in.args.length > 3) ? in.args[3] : -1;
            int value = (in.args != null && in.args.length > 4) ? in.args[4] : 0;

            List<String> notes = new ArrayList<String>();
            List<int[]> plays = new ArrayList<int[]>();
            if (gpr >= 0) {
                Libbluray.writeGPR(gpr, value);
                notes.add("GPR " + gpr + " = " + value + " before the run");
            }
            hdmv.VM vm = new hdmv.VM();
            vm.hdmv_vm_init();
            if (0 != vm.hdmv_vm_select_object(objectId)) {
                notes.add("movie object " + objectId + ": the VM refused to select it");
                return objectAnswer(in.id, plays, notes);
            }

            long deadline = java.lang.System.currentTimeMillis() + budgetMs;
            int steps = 0;
            while (vm.hdmv_vm_running()) {
                if (java.lang.System.currentTimeMillis() >= deadline) {
                    notes.add("cut off after " + budgetMs + "ms at step " + steps);
                    break;
                }
                if (plays.size() >= cap) {
                    notes.add("stopped at the " + cap + " playlist cap");
                    break;
                }
                if (vm.hdmv_vm_run() < 0) {
                    notes.add("the program stopped itself at step " + steps);
                    break;
                }
                steps++;
                hdmv.VM.HDMV_EVENT evt;
                while (null != (evt = vm.hdmv_vm_get_event())) {
                    if (evt instanceof hdmv.VM.HDMV_EVENT_PLAY_PL) {
                        hdmv.VM.HDMV_EVENT_PLAY_PL pl = (hdmv.VM.HDMV_EVENT_PLAY_PL) evt;
                        plays.add(new int[] { pl.playlist, pl.playitem, pl.playmark });
                        // Resume so the program carries on to the NEXT playlist.
                        // Without this the VM stays suspended on the first one
                        // and an object that plays 22 reports 1.
                        vm.hdmv_vm_resume();
                    } else if (evt instanceof hdmv.VM.HDMV_EVENT_TITLE) {
                        notes.add("jumps to title "
                                + ((hdmv.VM.HDMV_EVENT_TITLE) evt).title + " at step " + steps);
                    } else if (evt instanceof hdmv.VM.HDMV_EVENT_PLAY_STOP) {
                        vm.hdmv_vm_resume();
                    }
                }
            }
            notes.add("movie object " + objectId + ": " + plays.size()
                    + " playlist(s) over " + steps + " step(s)");
            return objectAnswer(in.id, plays, notes);
        }
    }

    /**
     * Sweep a dispatcher: set its selector register to every value in a range
     * and run it, collecting the playlist each value reaches.
     *
     * This is the whole point of the movie-object runner. A BD-J disc hides its
     * navigation behind a register the Java sets; sweeping the register asks the
     * disc's OWN program what each setting plays, which is an answer about the
     * disc rather than about how patient the host was with an Xlet.
     *
     * in.args[0] = the movie object id
     * in.args[1] = the GPR the dispatcher switches on
     * in.args[2] = first value, in.args[3] = last value (inclusive)
     * in.args[4] = ms per run (0 -> 3000)
     */
    static class Dispatch implements Action {
        public Blob action(Blob in) throws Exception {
            int objectId = in.args[0];
            int gpr = in.args[1];
            int from = in.args[2];
            int to = in.args[3];
            int budgetMs = (in.args.length > 4 && in.args[4] > 0) ? in.args[4] : 3000;

            List<String> notes = new ArrayList<String>();
            List<int[]> rows = new ArrayList<int[]>();
            notes.add("movie object " + objectId + ", GPR " + gpr + " swept " + from + ".." + to);

            for (int value = from; value <= to; value++) {
                Blob one = new Blob(0);
                one.args = new int[] { objectId, budgetMs, 64, gpr, value };
                Blob got = new RunObject().action(one);
                int found = got.args[0];
                for (int i = 0; i < found; i++) {
                    // {selector value, playlist, playitem, playmark}
                    rows.add(new int[] { value, got.args[1 + i * 3], got.args[2 + i * 3],
                                         got.args[3 + i * 3] });
                }
                if (found > 0) {
                    notes.add("GPR " + gpr + "=" + value + " -> " + found + " playlist(s)");
                }
            }
            notes.add("swept " + (to - from + 1) + " value(s), " + rows.size() + " play(s) found");

            Blob out = new Blob(in.id);
            int[] args = new int[1 + rows.size() * 4];
            args[0] = rows.size();
            for (int i = 0; i < rows.size(); i++) {
                int[] r = rows.get(i);
                args[1 + i * 4] = r[0];
                args[2 + i * 4] = r[1];
                args[3 + i * 4] = r[2];
                args[4 + i * 4] = r[3];
            }
            out.args = args;
            out.strings = notes.toArray(new String[notes.size()]);
            return out;
        }
    }

    /**
     * Stops an exploration that has started going in circles.
     *
     * Modelled on MakeMKV's own detectors -- `com.makemkv.e` builds two,
     * `f(5, 30)` for playlists and `f(3, 30)` for titles: **the same value seen
     * `limit` times inside a `windowSeconds` window means stop**. A menu is a
     * graph with cycles, so an explorer without one of these does not finish; a
     * fixed step budget instead would either cut a deep menu short or spin on a
     * shallow one.
     */
    static final class Repetition {
        private final int limit;
        private final long windowMs;
        private final List<long[]> seen = new ArrayList<long[]>();   // {value, when}

        Repetition(int limit, int windowSeconds) {
            this.limit = limit;
            this.windowMs = windowSeconds * 1000L;
        }

        /** Record `value`; true once it has recurred too often to be progress. */
        boolean sawAgain(int value) {
            long now = java.lang.System.currentTimeMillis();
            for (java.util.Iterator<long[]> it = seen.iterator(); it.hasNext();) {
                if (now - it.next()[1] > windowMs) {
                    it.remove();
                }
            }
            int count = 1;
            for (long[] entry : seen) {
                if (entry[0] == value) {
                    count++;
                }
            }
            seen.add(new long[] { value, now });
            return count >= limit;
        }
    }

    /**
     * Explore the disc by HIJACKING its own title jumps.
     *
     * # This is MakeMKV's method, and mine was not
     *
     * The previous version walked the menu: restart, press `down` N times,
     * press ENTER, attribute what played to entry N. It ran, the loop detector
     * worked -- and every entry produced the same playlist, because the
     * navigation key never moved the highlighted button.
     *
     * Reading MakeMKV settled it. Its Java driver contains **no key, AWT,
     * HScene or UserEvent code at all** -- checked across all 48 classes of the
     * jar embedded in makemkvcon. It never navigates a menu. What
     * `com.makemkv.e` does instead is wait for the disc to make its OWN
     * `selectTitleN` call and overwrite `pile[1]` with the title it wants:
     *
     *     if (startXlet seen) {
     *         recording = true;
     *         if (redirect) pile[1] = wanted &amp; 0xffff;
     *     }
     *
     * `control.Gate` hands a freak the MUTABLE argument array, so the disc's own
     * code performs the transition -- with whatever internal state that requires
     * -- and only the DESTINATION is replaced. No menu has to be understood, and
     * no button has to be found.
     *
     * So each probe here provokes exactly one title jump (the ENTER the menu
     * already responds to) and redirects it at the target title, then records
     * what the disc plays on arrival.
     *
     * in.args[0] = the title to start from, whose jump gets hijacked (default 0)
     * in.args[1] = how many target titles to try (default 12)
     * in.args[2] = ms between key presses (default 2000)
     * in.args[3] = ms to let the title settle after each restart (default 5000)
     * in.strings[1] = keys that provoke the jump, default "enter"
     */
    static class Explore implements Action {
        public Blob action(Blob in) throws Exception {
            int fromTitle = (in.args != null && in.args.length > 0) ? in.args[0] : 0;
            int targets = (in.args != null && in.args.length > 1 && in.args[1] > 0) ? in.args[1] : 12;
            int stepMs = (in.args != null && in.args.length > 2 && in.args[2] > 0) ? in.args[2] : 2000;
            int settleMs = (in.args != null && in.args.length > 3 && in.args[3] > 0) ? in.args[3] : 5000;
            String prefix = in.getString(1) == null ? "enter" : in.getString(1);
            int[] wake = parseKeys(prefix);

            List<String> notes = new ArrayList<String>();
            List<int[]> rows = new ArrayList<int[]>();
            // MakeMKV's own limits (5 playlists, 3 titles), over a window long
            // enough to span an exploration rather than continuous play: a probe
            // here costs seconds, so a 30-second window would hold only two of
            // them and fire on the second repeat instead of the fifth.
            Repetition playlistLoop = new Repetition(5, 600);
            int total = Libbluray.numTitles();
            if (targets > total) {
                targets = total;
            }
            notes.add("hijacking title jumps out of title " + fromTitle + " toward titles 1.."
                    + targets + ", provoked with '" + prefix + "'");

            for (int target = 1; target <= targets; target++) {
                if (watcher == null) {
                    break;
                }
                watcher.forceTitle = target;
                watcher.startedXlet = null;          // re-arm the gate for this probe
                Libbluray.startTitle(fromTitle);
                Thread.sleep(settleMs);
                startApplications(new ArrayList<String>());
                focusState(new ArrayList<String>(), true);

                // Baseline AFTER the menu has settled: a menu plays a looping
                // background playlist on entry, and counting that as a result of
                // the jump would attribute it to every target.
                int before = watcher.selections.size();
                for (int i = 0; i < wake.length; i++) {
                    pressKey(wake[i]);
                    Thread.sleep(stepMs);
                }
                Thread.sleep(stepMs * 2L);

                boolean stop = false;
                int found = 0;
                synchronized (watcher.selections) {
                    for (int j = before; j < watcher.selections.size(); j++) {
                        int[] sel = watcher.selections.get(j);
                        if (sel[0] < 0) {
                            continue;                 // the jump itself, not a result
                        }
                        rows.add(new int[] { target, sel[0], sel[1], sel[2] });
                        found++;
                        stop |= playlistLoop.sawAgain(sel[0]);
                    }
                }
                notes.add("title " + target + ": " + found + " playlist(s)");
                if (stop) {
                    notes.add("stopped at title " + target
                            + ": the same playlists keep coming back, which is where MakeMKV stops");
                    break;
                }
            }
            if (watcher != null) {
                watcher.forceTitle = -1;
            }
            notes.add(rows.size() + " playlist selection(s) recorded");

            Blob out = new Blob(in.id);
            int[] args = new int[1 + rows.size() * 4];
            args[0] = rows.size();
            for (int i = 0; i < rows.size(); i++) {
                int[] r = rows.get(i);
                args[1 + i * 4] = r[0];
                args[2 + i * 4] = r[1];
                args[3 + i * 4] = r[2];
                args[4 + i * 4] = r[3];
            }
            out.args = args;
            out.strings = notes.toArray(new String[notes.size()]);
            return out;
        }
    }

    /** `{count, then playlist/playitem/playmark triples}` plus the notes. */
    static Blob objectAnswer(int id, List<int[]> plays, List<String> notes) {
        Blob out = new Blob(id);
        int[] args = new int[1 + plays.size() * 3];
        args[0] = plays.size();
        for (int i = 0; i < plays.size(); i++) {
            int[] r = plays.get(i);
            args[1 + i * 3] = r[0];
            args[2 + i * 3] = r[1];
            args[3 + i * 3] = r[2];
        }
        out.args = args;
        out.strings = notes.toArray(new String[notes.size()]);
        return out;
    }

    /**
     * Run one HDMV title's navigation program, with a watchdog.
     *
     * The watchdog sets `LB`'s own stop flag rather than interrupting a thread:
     * `play_title_hdmv` tests it at the top of every VM iteration, so this stops
     * the program at an instruction boundary instead of somewhere undefined.
     */
    /**
     * How many selections one answer may carry.
     *
     * `Blob.writeExternal` throws when `2 + 4 * args.length > 1000`, so the
     * args array holds at most 249 ints. Three of them are the scan header,
     * leaving 246 for rows of four: 61 is the hard ceiling. The page stops at
     * 60, one row short, so a row that has already been accounted for cannot
     * push the answer over the serialiser's limit.
     *
     * The ceiling is enforced in TWO places, and both are needed. The scan loop
     * stops BEFORE a title when the page is already at the budget; and
     * {@link #addSelectionRows} TRUNCATES the rows a title just added. The
     * first check alone cannot hold the limit: how many selections a title
     * makes is only known after its own code has run, and a title that makes
     * several of them at the boundary used to write 62 rows, throw inside
     * `writeExternal`, and kill the JVM mid-answer.
     */
    static final int ROW_BUDGET = 60;

    /**
     * Append one title's `(playlist, playitem, playmark)` triples to a page.
     *
     * Returns how many selections did NOT fit. Zero is the normal case. A
     * non-zero count means the caller must end the page after this title: the
     * title's selections are whatever its own code chose, so the only bounded
     * answer is to keep the rows that fit and report the rest as dropped. The
     * alternative -- serialising them anyway -- throws in
     * `Blob.writeExternal` and reaches the host as a truncated stream.
     */
    static int addSelectionRows(List<int[]> rows, int title, int[] flat) {
        int dropped = 0;
        for (int k = 0; k + 2 < flat.length; k += 3) {
            if (rows.size() >= ROW_BUDGET) {
                dropped++;
                continue;
            }
            rows.add(new int[] { title, flat[k], flat[k + 1], flat[k + 2] });
        }
        return dropped;
    }

    /** A scan answer: `[rows, resume-from, total]` then four ints per row. */
    static int[] pageArgs(List<int[]> rows, int next, int total) {
        int[] args = new int[3 + rows.size() * 4];
        args[0] = rows.size();
        args[1] = next;
        args[2] = total;
        for (int i = 0; i < rows.size(); i++) {
            int[] r = rows.get(i);
            args[3 + i * 4] = r[0];
            args[4 + i * 4] = r[1];
            args[5 + i * 4] = r[2];
            args[6 + i * 4] = r[3];
        }
        return args;
    }

    /**
     * How many titles one call may walk.
     *
     * The row budget bounds the ANSWER; this bounds the TIME. Eight titles at
     * the default 20s ceiling is at most about three minutes per page, which is
     * short enough that the host sees progress and long enough that the paging
     * overhead is irrelevant.
     */
    static final int TITLE_BUDGET = 8;

    /**
     * Which rows each distinct program produced, and which title ran it.
     *
     * Keyed by the program the title points at (`BD-J 12345`, `HDMV #3`), so a
     * second title pointing at the same one is answered rather than re-run.
     * Static because a scan is PAGED and the knowledge has to outlive one call.
     */
    static final java.util.Map byObject = new java.util.HashMap();
    static final java.util.Map representative = new java.util.HashMap();

    static void scanHdmvTitle(final int title, int budgetMs) throws Exception {
        final Thread runner = Thread.currentThread();
        Thread watchdog = new Thread(new Watchdog(runner, budgetMs), "ldb-hdmv-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
        try {
            LB.selectTitleN(0, title);
        } finally {
            watchdog.interrupt();
        }
    }

    /** Cuts an HDMV program off if it outstays its budget. */
    static class Watchdog implements Runnable {
        private final Thread runner;
        private final int budgetMs;

        Watchdog(Thread runner, int budgetMs) {
            this.runner = runner;
            this.budgetMs = budgetMs;
        }

        public void run() {
            try {
                Thread.sleep(budgetMs);
            } catch (InterruptedException e) {
                return; // the program finished on its own, which is the normal case
            }
            LB.stopTitleHDMV();
            java.lang.System.out.println("[ldb.scan] HDMV program cut off after " + budgetMs
                    + "ms (thread " + runner.getName() + ")");
        }
    }

    /** Start a BD-J title, start anything it left un-started, and watch. */
    /**
     * Start one BD-J title and wait until it CHOOSES, or until the budget runs
     * out — whichever comes first.
     *
     * # Why the budget is a deadline and not a duration
     *
     * This used to `sleepUntil(deadline, deadline)` unconditionally: every
     * title cost the full budget whether it answered in the first second or
     * never. That made the budget a straight trade between speed and truth, and
     * the default was set for speed — 2.5 s across a 91-title disc.
     *
     * MEASURED on ALIEN: at 2.5 s **every one of its 89 BD-J titles reported
     * nothing**. Given 25 s, title 1 started
     * `com.foxbd.sdac.alien.ww.StandardMenuXlet`, ran it, and selected
     * `00003.mpls`. The scan was not broken; it was being interrupted, and the
     * result of an interrupted scan looks exactly like the result of a disc
     * that plays nothing.
     *
     * Polling for the answer removes the trade. A title that decides in two
     * seconds costs two seconds, so the budget can be generous enough for the
     * slow ones without the fast ones paying for it.
     *
     * After the first selection it waits a little longer on purpose: a title
     * that selects a playlist and then immediately jumps to another is
     * describing a sequence, and stopping on the first row would record half of
     * it.
     */
    static void scanBdjTitle(int title, int budgetMs) throws Exception {
        long deadline = java.lang.System.currentTimeMillis() + budgetMs;
        int before = watcher == null ? 0 : watcher.selections.size();
        Libbluray.startTitle(title);
        sleepUntil(java.lang.System.currentTimeMillis() + Math.min(1000, budgetMs), deadline);

        // -- WAIT ON EVENTS, NOT ON THE CLOCK ------------------------------
        //
        // Transcribed from makemkvcon's own BD-J driver (`com.makemkv.s.a`,
        // `com.makemkv.u`, in the classes it serves to the JVM). Its wait is
        // `u.a(long)`: a Vector queue with `wait(timeout)`/`notify()`, fed by
        // ServiceContextListener and AppStateChangeEventListener, and it
        // returns THE MOMENT the platform says something --
        // NormalContentEvent, SelectionFailedEvent,
        // ServiceContextDestroyedEvent, PresentationTerminatedEvent. Its 20s is
        // a CEILING for a title that never speaks, not a cost every title pays.
        //
        // Ours slept the budget and then polled. On a disc whose applications
        // fail, every title cost the full ceiling: MEASURED on ALIEN, 93
        // entries x 20s = over half an hour, against MakeMKV doing the same
        // disc in a fraction of it. The difference was never the JVM; it was
        // waiting on a clock instead of on the platform.
        AppEvents events = new AppEvents();
        int listening = events.listen();
        startApplications(new ArrayList<String>());
        long settledCheckFrom = java.lang.System.currentTimeMillis() + SETTLE_GRACE_MS;
        while (java.lang.System.currentTimeMillis() < deadline) {
            if (watcher != null && watcher.selections.size() > before) {
                // It chose. Keep watching briefly: a title that selects and
                // then jumps is describing a sequence, and stopping on the
                // first row would record half of it.
                sleepUntil(java.lang.System.currentTimeMillis() + SETTLE_AFTER_MS, deadline);
                break;
            }
            // Not before the grace period: `start()` is asynchronous, and
            // asking whether everything has settled in the first instant after
            // it would answer "yes" about applications that have not begun.
            if (listening > 0
                && java.lang.System.currentTimeMillis() >= settledCheckFrom
                && events.allSettled()) {
                // Every application this title declares has reached a state it
                // will not leave -- destroyed, or failed to start. Nothing is
                // going to choose a playlist, and waiting out the remaining
                // budget would only make the scan slower without making it
                // more truthful.
                break;
            }
            long left = deadline - java.lang.System.currentTimeMillis();
            if (left <= 0) {
                break;
            }
            events.take(Math.min(left, POLL_MS));
        }
        events.stop();
    }

    /**
     * The platform's application-state events, as a queue that can be waited on.
     *
     * MakeMKV's `com.makemkv.u` is this shape exactly: a listener that enqueues
     * and a blocking take. The point is not the queue, it is that a thread
     * asking "has anything happened?" gets woken BY the platform rather than
     * asking again on a timer.
     *
     * `allSettled` is the early exit: an application that has been destroyed or
     * that failed to load will not start a playlist however long it is given.
     */
    static final class AppEvents implements jail.org.dvb.application.AppStateChangeEventListener {
        private final List<Object> queue = new ArrayList<Object>();
        private org.videolan.BDJAppProxy[] apps = null;

        /** Attach to every application of the current title. Returns how many. */
        int listen() {
            try {
                Object db = org.videolan.BDJAppsDatabase.getAppsDatabase();
                if (!(db instanceof org.videolan.BDJAppsDatabase)) {
                    return 0;
                }
                apps = ((org.videolan.BDJAppsDatabase) db).getAppProxys();
                if (apps == null) {
                    return 0;
                }
                for (int i = 0; i < apps.length; i++) {
                    apps[i].addAppStateChangeEventListener(this);
                }
                return apps.length;
            } catch (Throwable e) {
                apps = null;
                return 0;
            }
        }

        void stop() {
            if (apps == null) {
                return;
            }
            for (int i = 0; i < apps.length; i++) {
                try {
                    apps[i].removeAppStateChangeEventListener(this);
                } catch (Throwable e) {
                    // A proxy that has gone away cannot be unsubscribed from,
                    // and that is the normal end of a title rather than a fault.
                }
            }
            apps = null;
        }

        /**
         * True when no application can still do anything.
         *
         * # Why DESTROYED only, and why failures are counted from EVENTS
         *
         * `APP_NOT_LOADED` is also the state an application sits in BEFORE
         * `start()` takes effect. Treating it as settled would end the wait
         * before the Xlet had begun -- reintroducing "every title plays
         * nothing", and silently, since the run would simply be fast and empty.
         *
         * So the only state read as terminal is `APP_DESTROYED`, and the other
         * way out is a `hasFailed()` event, which is the platform SAYING the
         * application will not run. MakeMKV reads the equivalent signal one
         * level up (`SelectionFailedEvent`, `ServiceContextDestroyedEvent`).
         */
        boolean allSettled() {
            if (apps == null || apps.length == 0) {
                return false;
            }
            if (failed >= apps.length) {
                return true;
            }
            for (int i = 0; i < apps.length; i++) {
                try {
                    if (apps[i].getState() != APP_DESTROYED) {
                        return false;
                    }
                } catch (Throwable e) {
                    // A proxy that cannot be asked is not evidence that it has
                    // finished, so this is NOT counted as settled.
                    return false;
                }
            }
            return true;
        }

        private int failed = 0;

        public synchronized void stateChange(jail.org.dvb.application.AppStateChangeEvent e) {
            try {
                if (e.hasFailed()) {
                    failed++;
                }
            } catch (Throwable t) {
                // An event that will not answer is just an event.
            }
            queue.add(e);
            notifyAll();
        }

        /** Block until an event arrives or `ms` elapses. */
        synchronized Object take(long ms) {
            if (queue.isEmpty() && ms > 0) {
                try {
                    wait(ms);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
            return queue.isEmpty() ? null : queue.remove(0);
        }
    }

    /** The longest a wake-up is allowed to be late when no event arrives. */
    static final int POLL_MS = 250;
    /**
     * How long after `start()` before "everything has settled" is believed.
     *
     * `BDJAppProxy.start()` is asynchronous. Without this, the first check runs
     * while the applications are still NOT_LOADED and reads as "nothing will
     * ever happen" -- fast, empty, and wrong.
     */
    static final int SETTLE_GRACE_MS = 2000;
    /**
     * How long to keep watching after the FIRST selection, for the rest of a
     * sequence. Long enough for a jump to land, short enough that it is not a
     * second budget.
     */
    static final int SETTLE_AFTER_MS = 1500;

    /**
     * The remote-control keys `Libbluray.processEvent` understands, by the names
     * a person would use. Taken from the switch in `Libbluray.processEventImpl`
     * (`BDJ_EVENT_VK_KEY`), which is the only place the mapping exists: the
     * parameter's low 16 bits pick the key and the high bits say which of
     * pressed / typed / released to deliver.
     */
    static final String[] KEY_NAMES = {
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", null,
        "popup", "up", "down", "left", "right", "enter",
    };

    /** `Libbluray`'s event id for a remote key, and the three edge flags. */
    static final int BDJ_EVENT_VK_KEY = 16;
    static final int KEY_PRESSED = 0x80000000, KEY_TYPED = 0x40000000, KEY_RELEASED = 0x20000000;

    /**
     * Report the platform's focus state, and give the disc's HScene focus if
     * nothing has it.
     *
     * # Why focus decides whether any key can ever land
     *
     * `EventManager.receiveKeyEventN` consumes a key only if some listener list
     * matches, and the AWT route it falls back on -- `BDJHelper.postKeyEvent` --
     * begins `Component focusOwner = BDToolkitAccess.getAccess().getFocusedWindow();`
     * and DROPS the event when that is null. `GUIManager.getFocusHSceneContext`
     * likewise walks up from `getFocusOwner()` and answers null when nothing is
     * focused. On a real player the root window is focused because there is a
     * screen; in a headless sandbox nothing ever assigns it.
     *
     * So this reports what the state IS -- the measurement -- and then tries to
     * fix it, reporting both. Guessing at either is what made three rounds of
     * key-pressing uninformative.
     */
    static List<String> focusState(List<String> into, boolean grant) {
        try {
            org.videolan.GUIManager gui = org.videolan.GUIManager.getInstance();
            into.add("focus: root window " + (gui == null ? "ABSENT" : "present")
                    + ", focus owner " + describe(gui == null ? null : gui.getFocusOwner()));
            if (gui == null || !grant) {
                return into;
            }
            // NOT setVisible(true): the jailed Frame recurses on it and dies
            // with a StackOverflowError. Focus already belongs to an HScene on
            // this disc, so only the absent case needs any action.
            if (gui.getFocusOwner() == null) {
                jail.java.awt.Component scene = firstHScene(gui);
                if (scene == null) {
                    into.add("focus: no HScene among " + gui.getComponentCount()
                            + " child component(s)");
                } else {
                    scene.requestFocus();
                    into.add("focus: granted to " + describe(scene)
                            + ", owner now " + describe(gui.getFocusOwner()));
                }
            }
        } catch (Throwable e) {
            into.add("focus: FAILED to inspect -- " + e);
        }
        return into;
    }

    /**
     * Post a key straight onto the FOCUS OWNER's event queue.
     *
     * # Why blues' own AWT route cannot work from here
     *
     * `impl.java.awt.BDJHelper.postKeyEvent` targets
     * `BDToolkitAccess.getAccess().getFocusedWindow()` -- the root WINDOW. The
     * queue for a component is found by `BDToolkitBase.getEventQueue(Component)`,
     * which walks UP the tree looking each component up in a per-Xlet
     * `contextMap`. The root window is shared by every Xlet and is in no
     * context's map, so the walk runs off the top and returns null --
     * `getEventQueue() failed: no context`. Every key delivered that way is
     * dropped before it reaches anything.
     *
     * MEASURED: `GUIManager.getFocusOwner()` is a `jail.org.havi.ui.HScene`, and
     * an HScene belongs to exactly one Xlet, so it IS in the map. Posting to the
     * focus owner rather than to the window is the delivery blues intends, aimed
     * at the component that can actually receive it.
     */
    static boolean postKeyToFocusOwner(int id, int keyCode, char keyChar) {
        try {
            org.videolan.GUIManager gui = org.videolan.GUIManager.getInstance();
            jail.java.awt.Component target = gui == null ? null : gui.getFocusOwner();
            if (target == null) {
                return false;
            }
            jail.java.awt.EventQueue queue =
                    impl.java.awt.BDToolkitAccess.getAccess().getEventQueue(target);
            if (queue == null) {
                return false;
            }
            queue.postEvent(new jail.java.awt.event.KeyEvent(target, id,
                    java.lang.System.currentTimeMillis(), 0, keyCode, keyChar));
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    /** The first HScene anywhere in a container tree, or null. */
    static jail.java.awt.Component firstHScene(jail.java.awt.Container root) {
        jail.java.awt.Component[] kids = root.getComponents();
        for (int i = 0; i < kids.length; i++) {
            if (kids[i] instanceof jail.org.havi.ui.HScene) {
                return kids[i];
            }
            if (kids[i] instanceof jail.java.awt.Container) {
                jail.java.awt.Component deeper = firstHScene((jail.java.awt.Container) kids[i]);
                if (deeper != null) {
                    return deeper;
                }
            }
        }
        return null;
    }

    static String describe(jail.java.awt.Component c) {
        return c == null ? "NONE" : c.getClass().getName();
    }

    /**
     * Deliver one key as a full press/type/release, and SAY WHETHER IT LANDED.
     *
     * `Libbluray.processEvent` returns whether any listener consumed the event,
     * and throwing that away was why "the disc ignores our keys" and "our keys
     * never reach the disc" looked identical. `receiveKeyEventN` tries, in
     * order, an exclusive AWT listener on the focused HScene, then exclusive
     * and shared UserEvent listeners -- so a `false` here means NOTHING in the
     * disc's code is listening for that key, which is a fact about the disc.
     *
     * The AWT path is tried as well, because it needs only a focused WINDOW
     * (`BDRootWindow`'s constructor makes itself one) rather than a focused
     * HScene, and a disc that uses plain `KeyListener`s is reachable that way
     * when the HAVi route is not.
     */
    static String pressKey(int key) {
        boolean viaPlatform = Libbluray.processEvent(
                BDJ_EVENT_VK_KEY, key | KEY_PRESSED | KEY_TYPED | KEY_RELEASED);
        boolean viaAwt = false;
        try {
            viaAwt = impl.java.awt.BDJHelper.postKeyEvent(401 /* KEY_PRESSED */, 0, key)
                   | impl.java.awt.BDJHelper.postKeyEvent(402 /* KEY_RELEASED */, 0, key);
        } catch (Throwable e) {
            return "key " + KEY_NAMES[key] + ": platform=" + viaPlatform + " awt FAILED " + e;
        }
        // The route that actually reaches a component, see above. The AWT key
        // codes are the real ones: VK_ENTER is 10, the arrows are 37..40.
        int awtCode = awtKeyCode(key);
        boolean viaFocus = postKeyToFocusOwner(401, awtCode, (char) 0xffff)
                         | postKeyToFocusOwner(402, awtCode, (char) 0xffff);
        return "key " + KEY_NAMES[key] + ": platform=" + viaPlatform + ", awt=" + viaAwt
                + ", focusOwner=" + viaFocus;
    }

    /**
     * A remote-control key as `java.awt.event.KeyEvent` spells it.
     *
     * `Libbluray.processEventImpl`'s own switch is the source: it maps its
     * compact indices onto `KeyEvent.VK_*` / `HRcEvent.VK_*`, and a component
     * listening for keys compares against those, not against the indices.
     */
    static int awtKeyCode(int key) {
        switch (key) {
            case 12: return 38;   // VK_UP
            case 13: return 40;   // VK_DOWN
            case 14: return 37;   // VK_LEFT
            case 15: return 39;   // VK_RIGHT
            case 16: return 10;   // VK_ENTER
            case 11: return 461;  // HRcEvent.VK_POPUP_MENU
            default: return key >= 0 && key <= 9 ? 48 + key : key;
        }
    }

    /**
     * `"enter,down,enter"` or `"16,13,16"` -> the key numbers. An unknown name
     * is skipped rather than guessed, and the count of what was actually sent is
     * reported back, so a typo shows up as "sent 2 of 3" instead of as a title
     * that chose nothing.
     */
    static int[] parseKeys(String script) {
        if (script == null || script.trim().length() == 0) {
            return new int[0];
        }
        String[] parts = script.split(",");
        int[] keys = new int[parts.length];
        int n = 0;
        for (String raw : parts) {
            String want = raw.trim().toLowerCase();
            if (want.length() == 0) {
                continue;
            }
            int found = -1;
            for (int i = 0; i < KEY_NAMES.length; i++) {
                if (want.equals(KEY_NAMES[i])) {
                    found = i;
                    break;
                }
            }
            if (found < 0) {
                try {
                    found = Integer.parseInt(want);
                } catch (NumberFormatException e) {
                    java.lang.System.out.println("ldb.Boot: no such key '" + want + "'");
                    continue;
                }
            }
            keys[n++] = found;
        }
        int[] out = new int[n];
        java.lang.System.arraycopy(keys, 0, out, 0, n);
        return out;
    }

    /** Sleep to `until`, never past `deadline`, in slices so it stays killable. */
    static void sleepUntil(long until, long deadline) throws InterruptedException {
        long stop = Math.min(until, deadline);
        while (java.lang.System.currentTimeMillis() < stop) {
            Thread.sleep(50);
        }
    }

    /** Set a property only when the driver has not already been given one. */
    static void setDefault(Properties props, String key, String value) {
        if (props.getProperty(key) == null) {
            props.setProperty(key, value);
        }
    }

    /** The title table on its own, for a session that is already open. */
    static class Titles implements Action {
        public Blob action(Blob in) throws Exception {
            return titleTable(in.id, "titles");
        }
    }

    /**
     * The disc's titles, flattened into a Blob: four ints each --
     * title number, object type (1 HDMV, 2 BD-J), playback type, id.
     * The strings carry the BD-J object names, one per title, empty for HDMV,
     * so nothing has to be guessed on the host side.
     */
    static Blob titleTable(int id, String what) {
        int n = Libbluray.numTitles();
        Blob out = new Blob(id);
        List<int[]> rows = new ArrayList<int[]>();
        List<String> names = new ArrayList<String>();
        for (int i = 0; i <= n; i++) {
            TitleInfo t = Libbluray.getTitleInfo(i);
            if (t == null) {
                continue;
            }
            rows.add(new int[] { t.getTitleNum(), t.isBdj() ? 2 : (t.isHdmv() ? 1 : 0),
                                 t.getPlaybackType(), t.getHdmvOID() });
            names.add(t.getBdjoName() == null ? "" : t.getBdjoName());
        }
        // -- TWO ints per title, not four ------------------------------------
        //
        // `Blob.writeExternal` throws a bare IOException when the args array
        // exceeds 249 ints. At four ints per title that is 62 titles. MEASURED
        // on ALIEN, which declares 91: `open` succeeded, its ANSWER did not fit,
        // and the JVM died writing it -- the host saw a truncated stream, with
        // nothing to say the cause was an arithmetic limit in a serialiser.
        //
        // So kind, playback type and HDMV object id are packed into one int.
        // They are 2, 8 and 16 bits of real range against 32 available, so
        // nothing is lost:
        //
        //     bits  0..15   HDMV object id  (0xffff = none)
        //     bits 16..23   playback type
        //     bits 24..25   kind: 0 unknown, 1 HDMV, 2 BD-J
        //
        // That fits 124 titles. Beyond that the table is TRUNCATED rather than
        // thrown: args[0] is the disc's real title count, so a reader can always
        // see that it did not get all of them.
        int room = (249 - 2) / 2;
        int kept = rows.size() < room ? rows.size() : room;
        int[] args = new int[2 + kept * 2];
        args[0] = n;
        args[1] = kept;
        for (int i = 0; i < kept; i++) {
            int[] r = rows.get(i);
            args[2 + i * 2] = r[0];
            args[3 + i * 2] = (r[1] << 24) | ((r[2] & 0xff) << 16) | (r[3] & 0xffff);
        }
        out.args = args;
        String[] strings = new String[kept + 1];
        strings[0] = what;
        for (int i = 0; i < kept; i++) {
            strings[i + 1] = names.get(i);
        }
        out.strings = strings;
        return out;
    }

    /**
     * Start one title and write down every playlist its code asks to play.
     *
     * in.args[0] = the title number (0 is the top menu, 0xffff first playback)
     * in.args[1] = how long to let it run, in milliseconds
     * in.args[2] = milliseconds between the key presses below (0 -> 1500)
     * in.strings[0] = an optional remote-control script, e.g. "enter,down,enter"
     *
     * The answer's args are triples -- playlist, playitem, playmark -- in the
     * order the disc asked for them, with a leading count; a playlist of -1
     * marks a TITLE jump, whose number is in the second slot. The strings carry
     * every intercepted call name, which is what makes a title that does nothing
     * distinguishable from a title that failed.
     *
     * WHY WAITING IS THE ONLY OPTION
     *
     * A BD-J title is an event-driven application: `startTitle` returns as soon
     * as the Xlet has been handed to the platform, and the playlist selection
     * happens later, on the platform's own threads, in response to events. There
     * is no "run to completion" to call. So the host says how long to listen,
     * and gets back what was heard in that time -- which is exactly why the
     * answer reports the calls it saw rather than a yes or no.
     */
    static class Play implements Action {
        public Blob action(Blob in) throws Exception {
            int title = (in.args != null && in.args.length > 0) ? in.args[0] : 1;
            int waitMs = (in.args != null && in.args.length > 1) ? in.args[1] : 5000;

            int gap = (in.args != null && in.args.length > 2 && in.args[2] > 0) ? in.args[2] : 1500;
            // args[3]: redirect the disc's own title jumps here (-1 = don't).
            if (watcher != null) {
                watcher.forceTitle = (in.args != null && in.args.length > 3) ? in.args[3] : -1;
            }
            String script = in.getString(0);

            int before = watcher == null ? 0 : watcher.selections.size();
            boolean started = Libbluray.startTitle(title);

            // A menu Xlet starts and then WAITS. Measured on
            // MY_OWN_PRIVATE_IDAHO: both Xlets reach startXlet cleanly, no
            // exception is thrown, and nothing is selected however long the host
            // sleeps -- because on a real player the next thing that happens is
            // a person pressing a button. So the driver can press them.
            long deadline = java.lang.System.currentTimeMillis() + waitMs;

            // Give the title a moment to load its applications, then start any
            // the disc left merely initialised -- see startApplications.
            List<String> appNotes = new ArrayList<String>();
            sleepUntil(java.lang.System.currentTimeMillis() + 2000, deadline);
            startApplications(appNotes);

            int[] keys = parseKeys(script);
            List<String> keyNotes = new ArrayList<String>();
            if (keys.length > 0) {
                focusState(keyNotes, true);
            }
            int sent = 0;
            for (int i = 0; i < keys.length; i++) {
                if (java.lang.System.currentTimeMillis() >= deadline) {
                    break;
                }
                sleepUntil(java.lang.System.currentTimeMillis() + gap, deadline);
                keyNotes.add(pressKey(keys[i]));
                sent++;
            }
            sleepUntil(deadline, deadline);

            Blob out = new Blob(in.id);
            List<int[]> got = new ArrayList<int[]>();
            if (watcher != null) {
                synchronized (watcher.selections) {
                    for (int i = before; i < watcher.selections.size(); i++) {
                        got.add(watcher.selections.get(i));
                    }
                }
            }
            int[] args = new int[2 + got.size() * 4];
            args[0] = started ? 1 : 0;
            args[1] = got.size();
            for (int i = 0; i < got.size(); i++) {
                int[] r = got.get(i);
                args[2 + i * 4] = r[0];
                args[3 + i * 4] = r[1];
                args[4 + i * 4] = r[2];
                args[5 + i * 4] = r[3];
            }
            out.args = args;
            List<String> calls = new ArrayList<String>();
            calls.add("title " + title + (started ? " started" : " REFUSED"));
            calls.addAll(appNotes);
            calls.addAll(keyNotes);
            dumpThreads(calls);
            calls.add("sent " + sent + " of " + keys.length + " key press(es)"
                    + (script == null || script.length() == 0 ? " (no script given)" : " [" + script + "]"));
            // The jail's own counters, so "nothing was selected" can be told
            // apart from "no disc class was ever successfully loaded".
            int[] seen = JailPolicy.stats();
            calls.add("jail: " + seen[1] + " of " + seen[0] + " names jailed, "
                    + (transformer == null ? 0 : transformer.classesTransformed)
                    + " class(es) transformed, "
                    + (transformer == null ? 0 : transformer.namesRewritten) + " reference(s) moved, "
                    + (transformer == null ? 0 : transformer.gluedCalls) + " call(s) glued, "
                    + (transformer == null ? 0 : transformer.gluedInstanceCalls) + " instance call(s) glued from "
                    + (transformer == null ? 0 : transformer.instanceGlueRefs) + " ref(s)");
            if (transformer != null) {
                for (String f : transformer.failures) {
                    calls.add("TRANSFORM FAILED: " + f);
                }
            }
            if (watcher != null) {
                synchronized (watcher.calls) {
                    // Deduplicated: a running title makes thousands of calls and
                    // the host wants to know WHICH, not how many.
                    for (String c : watcher.calls) {
                        if (!calls.contains(c)) {
                            calls.add(c);
                        }
                    }
                }
            }
            out.strings = calls.toArray(new String[calls.size()]);
            return out;
        }
    }
}
