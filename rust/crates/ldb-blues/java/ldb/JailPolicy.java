/*
 * ldb.JailPolicy -- the ONE answer to "is this class inside the sandbox?".
 *
 * WHY THIS CLASS EXISTS AT ALL
 *
 * blues.jar sandboxes a BD-J disc by putting a parallel implementation of the
 * platform under the package prefix `jail.`: the disc's `java.io.File` is
 * `jail.java.io.File`, its `javax.tv.xlet.Xlet` is `jail.javax.tv.xlet.Xlet`,
 * and so on for 1161 classes. Two separate things have to agree about which
 * names get that prefix:
 *
 *   1. `blues.Jail.classNameAddJail`, used by `jail.java.lang.ClassLoader` when
 *      it DEFINES a class -- it consults `Jail.map()` and prefixes any name the
 *      map does not contain.
 *   2. the bytecode transformer, which rewrites the references INSIDE a disc
 *      class before it is defined.
 *
 * If those two disagree by one class, the JVM refuses the class with a name
 * mismatch or a NoClassDefFoundError somewhere unrelated. So they are not
 * allowed to be two rules: both call this, and the rule is derived from the jar
 * rather than written down -- a class is jailed **iff blues.jar actually ships a
 * `jail.` replacement for it**, which is the only definition that cannot drift
 * as the jar changes.
 *
 * WHAT MAKEMKV DOES HERE INSTEAD
 *
 * `blues.Jail.setMap(byte[])` is called by NOTHING in the jar: MakeMKV's native
 * half sends a serialised `blues.ClassMap` enumerating the whole permitted JDK
 * surface. That table is not in the GPLv2 sources and is not in the shipped data
 * files, so it is not something to extract; it is something to derive. Deriving
 * it wholesale would mean enumerating java.base. Answering one name at a time
 * from the jar's own contents needs no enumeration and no list to maintain.
 *
 * Copyright (C) 2026 the openldb project. GPLv2 or later, matching blues.
 */
package ldb;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public final class JailPolicy {

    private JailPolicy() {
    }

    /** Answers are stable for a run and asked thousands of times. */
    private static final Map<String, Boolean> CACHE = new HashMap<String, Boolean>();

    /**
     * Does `name` (internal form, e.g. `java/io/File`) belong inside the jail?
     *
     * THE RULE, AND THE MEASUREMENT THAT FIXED IT
     *
     * The first version answered "yes iff blues ships a `jail.` replacement",
     * which is right for the platform and WRONG for the disc: it left the disc's
     * own classes outside the jail, and `impl.java.lang.ClassLoaderPeer` -- the
     * loader the VM itself calls when it resolves a reference -- reads a name
     * without the `jail.` prefix as "this cannot have come from jailed code" and
     * routes it to the host's class service instead of the disc's jar:
     *
     *     public Class loadClass(String name) throws ClassNotFoundException {
     *         if (Jail.classNameIsJail(name) == false) {
     *             AccessibleClassLoader root = Container.my().getClassLoader();
     *             return root.loadClass(name);
     *         }
     *         return peer.loadClass(Jail.classNameRemoveJail(name));
     *     }
     *
     * Observed exactly that way: `StandardMenuXlet` was defined under its own
     * name, its interface `jj` resolved through the peer, the peer asked this
     * host for a class only the disc has, and the load died as
     * `NoClassDefFoundError: jj`. **The `jail.` prefix is not decoration; it is
     * how the platform knows a class came from the disc.**
     *
     * So the rule has three cases, in this order:
     *   1. blues ships `jail/<name>` -> jailed. It is a platform class with a
     *      sandboxed replacement, which is the whole point of the jar.
     *   2. otherwise the real runtime can see it -> NOT jailed. `java/lang/String`
     *      has no replacement and must stay the real one.
     *   3. otherwise -> jailed. Nothing on this machine has this class, so it
     *      came off the disc, and disc code lives in the jail.
     */
    public static synchronized boolean isJailed(String name) {
        if (name == null || name.length() == 0) {
            return false;
        }
        if (name.startsWith("jail/")) {
            return false; // `jail.jail.X` is never right
        }
        Boolean known = CACHE.get(name);
        if (known != null) {
            return known.booleanValue();
        }
        boolean jailed;
        if (resource("jail/" + name + ".class.gz") || resource("jail/" + name + ".class")) {
            jailed = true;
        } else {
            jailed = !visibleToTheRealRuntime(name);
        }
        CACHE.put(name, Boolean.valueOf(jailed));
        return jailed;
    }

    /**
     * Can the JVM this runs on resolve `name` itself?
     *
     * `initialize = false`, so asking cannot run a static initialiser -- this is
     * a question about existence and must have no side effects. Any Throwable,
     * not just ClassNotFoundException, counts as "no": a class that cannot be
     * loaded here is one the disc must not be handed.
     */
    private static boolean visibleToTheRealRuntime(String name) {
        try {
            Class.forName(name.replace('/', '.'), false, ClassLoader.getSystemClassLoader());
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    /** The class file for `name`, un-gzipping the `.class.gz` form blues uses. */
    static byte[] classBytes(String name) throws java.io.IOException {
        ClassLoader cl = ClassLoader.getSystemClassLoader();
        java.io.InputStream in = cl == null ? null : cl.getResourceAsStream(name + ".class.gz");
        boolean gzipped = in != null;
        if (in == null) {
            in = cl == null ? null : cl.getResourceAsStream(name + ".class");
        }
        if (in == null) {
            return null;
        }
        try {
            if (gzipped) {
                in = new java.util.zip.GZIPInputStream(in);
            }
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    /**
     * Is this resource on the classpath?
     *
     * # Why this is not simply `ClassLoader.getSystemClassLoader()`
     *
     * It was, and it THREW on every disc that reached it. MEASURED on ALIEN,
     * repeatedly, throughout a scan:
     *
     * <pre>
     * java.security.AccessControlException: access denied
     *     ("java.lang.RuntimePermission" "getClassLoader")
     *   at ldb.JailPolicy.resource(JailPolicy.java:151)
     *   at ldb.JailPolicy.isJailed(...)  at blues.ClassMap.findEntry(...)
     *   at blues.Reflection.getTrapMethod(...)
     *   at jail.com.foxbd.sdac.alien.ww.StandardMenuXlet.startXlet(...)
     * </pre>
     *
     * The cause is a nice piece of circularity: this class is the JAIL POLICY,
     * and it runs INSIDE the sandbox it defines. BD-J's own
     * `BDJSecurityManager` denies `getClassLoader` to sandboxed code — quite
     * correctly — and that denial lands on the policy itself, which needed the
     * permission only to answer a question about the classpath. Every disc
     * event dispatched through reflection therefore threw before it could be
     * trapped.
     *
     * The fix asks for less. `Class.getClassLoader()` on **our own class**
     * performs no permission check when the caller's loader is the same one,
     * which it is by construction here. The system loader is tried only as a
     * fallback, and both attempts are guarded — a policy that throws while
     * being consulted is worse than one that answers "not found".
     */
    private static boolean resource(String path) {
        ClassLoader cl = null;
        try {
            // No check: the caller and the class share a loader.
            cl = JailPolicy.class.getClassLoader();
        } catch (SecurityException ignored) {
            // Cannot happen for our own class, and costs nothing to survive.
        }
        if (cl == null) {
            try {
                cl = ClassLoader.getSystemClassLoader();
            } catch (SecurityException ignored) {
                // The sandbox said no. Fall through to the classpath lookup
                // that needs no loader at all.
            }
        }
        try {
            return (cl == null ? JailPolicy.class.getResource("/" + path)
                               : cl.getResource(path)) != null;
        } catch (SecurityException ignored) {
            return false;
        }
    }

    /**
     * The `glue.` twin to call instead of `owner.member`, or null.
     *
     * # Read out of MakeMKV, not invented
     *
     * `com.makemkv.i` (their MethodVisitor, javap on the jar embedded in
     * makemkvcon) does exactly this: look the owner up in the class map, ask
     * `ClassInfo.find(name + descriptor)` for the member's TRAP flags, and when
     * the member is trapped rewrite the call to `glue/<owner>` -- prepending
     * `(Ljava/lang/Object;` to the descriptor for an instance method, so the
     * receiver becomes the first argument of a static call.
     *
     * Their trap flags come from a table the host ships. This project has no
     * such table -- but it does not need one, because **the trapped members of a
     * class are exactly the members its `glue.` twin declares**. That is
     * derivable from the jar, and it cannot drift from the twin the way a table
     * can.
     *
     * Only the STATIC form is redirected here. The instance form needs the call
     * site's opcode changed from `invokevirtual` to `invokestatic`, which a
     * constant-pool rewriter cannot do; those are left alone and counted, so the
     * gap is a number rather than a silence.
     */
    public static synchronized String glueOwner(String owner, String member, String descriptor) {
        if (owner == null || owner.startsWith("glue/") || owner.startsWith("jail/")) {
            return null;
        }
        String key = owner + "." + member + descriptor;
        String cached = GLUE.get(key);
        if (cached == null) {
            String glued = "glue/" + owner;
            cached = membersOf(glued).contains(member + descriptor) ? glued : "";
            GLUE.put(key, cached);
        }
        return cached.length() == 0 ? null : cached;
    }

    /** Would this member be redirected if it were called as an INSTANCE method? */
    public static synchronized boolean glueWantsInstanceCall(String owner, String member,
                                                             String descriptor) {
        if (owner == null || descriptor == null || !descriptor.startsWith("(")) {
            return false;
        }
        return membersOf("glue/" + owner)
                .contains(member + "(Ljava/lang/Object;" + descriptor.substring(1));
    }

    private static final Map<String, String> GLUE = new HashMap<String, String>();
    private static final Map<String, Set<String>> MEMBERS = new HashMap<String, Set<String>>();

    /** Every member a class declares, cached. Empty when there is no such class. */
    static synchronized Set<String> membersOf(String internalName) {
        Set<String> known = MEMBERS.get(internalName);
        if (known != null) {
            return known;
        }
        Set<String> out = new HashSet<String>();
        try {
            byte[] bytes = classBytes(internalName);
            if (bytes != null) {
                out = JailTransformer.membersOf(bytes);
            }
        } catch (Throwable e) {
            out = new HashSet<String>();
        }
        MEMBERS.put(internalName, out);
        return out;
    }

    /** `java/io/File` -> `jail/java/io/File`, or unchanged. Internal form. */
    public static String jail(String internalName) {
        return isJailed(internalName) ? "jail/" + internalName : internalName;
    }

    /**
     * How many names have been asked about, and how many were jailed -- a
     * driver that reports "0 jailed" has a broken resource lookup rather than a
     * disc that touches nothing, and those two must not look alike.
     */
    public static synchronized int[] stats() {
        int jailed = 0;
        for (Boolean b : CACHE.values()) {
            if (b.booleanValue()) {
                jailed++;
            }
        }
        return new int[] { CACHE.size(), jailed };
    }
}
