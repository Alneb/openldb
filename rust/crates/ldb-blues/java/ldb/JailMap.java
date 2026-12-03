/*
 * ldb.JailMap -- installs the class map `blues.Jail` needs, without a table.
 *
 * THE FAILURE THIS FIXES
 *
 * With no map, the first disc class to be loaded dies here:
 *
 *   ERROR: doLoad() failed: java.lang.NullPointerException:
 *     Cannot invoke "blues.ClassMap.findEntry(String)" because "blues.Jail.map" is null
 *       blues.Jail.classNameAddJail0
 *       jail.java.lang.ClassLoader.findLoadedClass
 *       org.videolan.BDJClassLoader.loadXlet
 *       org.videolan.BDJAppProxy.doLoad
 *
 * and `Libbluray.startTitle` catches it, so the title reports SUCCESS and plays
 * nothing. That is the whole explanation of "started=1, selections=0".
 *
 * HOW THE MAP IS INSTALLED WITHOUT ENUMERATING THE JDK
 *
 * `Jail.map` is private and settable only through `setMap(byte[])`, which
 * deserialises a `blues.ClassMap`. But `ClassMap.classes` is a PUBLIC field and
 * `findEntry` is a single `classes.get(...)`. So an empty map is installed the
 * supported way, and its backing map is then replaced with one that answers
 * `get` by asking [[JailPolicy]] -- the map's semantics ("present means NOT
 * jailed") reproduced exactly, computed per name instead of enumerated.
 *
 * No reflection and no setAccessible: this uses only public API of the GPLv2
 * sources, so a jar that changes will fail to COMPILE against this rather than
 * silently behave differently.
 *
 * Copyright (C) 2026 the openldb project. GPLv2 or later, matching blues.
 */
package ldb;

import blues.ClassInfo;
import blues.ClassMap;
import blues.Jail;
import java.io.ByteArrayOutputStream;
import java.io.ObjectOutputStream;
import java.util.HashMap;

public final class JailMap {

    private JailMap() {
    }

    /**
     * Install the map. Idempotent: a second call on an already-lazy map leaves
     * it alone, so re-opening a disc in one JVM does not rebuild anything.
     */
    public static void install() throws Exception {
        ClassMap existing = Jail.map();
        if (existing != null && existing.classes instanceof Lazy) {
            return;
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ObjectOutputStream out = new ObjectOutputStream(bytes);
        new ClassMap().writeExternal(out);
        out.flush();
        Jail.setMap(bytes.toByteArray());

        ClassMap map = Jail.map();
        if (map == null) {
            throw new IllegalStateException("blues.Jail.setMap refused an empty ClassMap");
        }
        map.classes = new Lazy();
    }

    /**
     * The backing map. `ClassMap.findEntry` normalises `.` to `/` before the
     * lookup and `ClassMap.getSuper` looks a superclass name up the same way, so
     * both arrive here in internal form and both are answered by one rule.
     *
     * A `null` answer means "not in the map", which `blues.Jail` reads as "put
     * this class in the jail". A non-null answer means the class passes through
     * to the real JDK.
     */
    static final class Lazy extends HashMap<String, ClassInfo> {

        private static final long serialVersionUID = 1L;

        @Override
        public ClassInfo get(Object key) {
            if (!(key instanceof String)) {
                return null;
            }
            String name = (String) key;
            if (JailPolicy.isJailed(name)) {
                return null;
            }
            ClassInfo cached = super.get(name);
            if (cached == null) {
                // `items` is left null on purpose: it carries per-member TRAP
                // flags, which are a MakeMKV policy and not something the jar
                // states. `ClassInfo.find` returns 0 for a null table, which is
                // the same answer as "this member has no traps".
                cached = new ClassInfo(name, 0);
                put(name, cached);
            }
            return cached;
        }

        @Override
        public boolean containsKey(Object key) {
            return get(key) != null;
        }
    }
}
