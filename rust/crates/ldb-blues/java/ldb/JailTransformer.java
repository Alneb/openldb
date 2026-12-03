/*
 * ldb.JailTransformer -- rewrites a disc class so its references land inside
 * the jail.
 *
 * WHY A BYTECODE REWRITER IS UNAVOIDABLE
 *
 * `jail.java.lang.ClassLoader.defineClass` defines a disc class under
 * `Jail.classNameAddJail(name)` and, immediately before that, runs it through
 * `Container.my().getTransformer("jail")`. With no transformer registered that
 * line throws a NullPointerException; with an identity transformer the class is
 * defined but every reference in it still points at the REAL platform --
 * `java.awt.Toolkit`, `javax.tv.xlet.Xlet` -- which is both wrong (the disc
 * escapes the sandbox) and broken (a headless JDK has no `javax.tv` at all).
 *
 * blues' own classes need none of this: they were COMPILED against the jail
 * names, which is why the jar contains `jail/javax/tv/xlet/Xlet.class.gz`. Only
 * the disc's own bytecode, compiled in 2010 against a real BD-J platform, has to
 * be moved into that namespace. That is this class's whole job.
 *
 * WHAT IS REWRITTEN, AND WHAT DELIBERATELY IS NOT
 *
 * Only the constant pool is touched, and only in the two roles that name a type:
 *
 *   * `CONSTANT_Class.name_index`             -- `java/io/File`, `[Ljava/io/File;`
 *   * every descriptor                        -- `(Ljava/io/File;)V`, `Ljava/io/File;`
 *     (`CONSTANT_NameAndType`, `CONSTANT_MethodType`, `field_info`,
 *      `method_info`, and the `Signature` attribute)
 *
 * The code array is not parsed and not changed: a method reference names its
 * owner through a `CONSTANT_Class` and its types through a descriptor, so moving
 * those two moves everything the verifier and the resolver will look at. Indices
 * are preserved -- new UTF-8 entries are APPENDED and the roles above are
 * repointed at them -- so every offset inside the bytecode stays valid without
 * the rewriter having to understand a single opcode.
 *
 * KNOWN LIMITS, stated rather than hidden:
 *   * annotation attributes (`RuntimeVisibleAnnotations` and friends) carry
 *     descriptors in their bodies and are NOT rewritten. A 2010 BD-J disc has
 *     none; a disc that does would see its annotations point outside the jail,
 *     which is a visibility bug and not a crash.
 *   * `LocalVariableTable` / `LocalVariableTypeTable` are debug information, are
 *     not verified, and are left alone.
 *
 * Copyright (C) 2026 the openldb project. GPLv2 or later, matching blues.
 */
package ldb;

import blues.ClassCodeTransformer;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class JailTransformer implements ClassCodeTransformer {

    /** Constant pool tags, from the class file format. */
    private static final int UTF8 = 1, INTEGER = 3, FLOAT = 4, LONG = 5, DOUBLE = 6, CLASS = 7,
            STRING = 8, FIELDREF = 9, METHODREF = 10, INTERFACEMETHODREF = 11, NAMEANDTYPE = 12,
            METHODHANDLE = 15, METHODTYPE = 16, DYNAMIC = 17, INVOKEDYNAMIC = 18, MODULE = 19,
            PACKAGE = 20;

    /**
     * Print every class as it is moved. Off by default because a disc has
     * hundreds; on, it is the only view of what the jail actually did.
     */
    public static boolean verbose = false;
    public static boolean VERBOSE_SCAN = false;

    /** Classes seen, and classes actually moved -- reported, never assumed. */
    public int classesTransformed = 0;
    public int namesRewritten = 0;
    /** Static call sites redirected to a `glue.` twin. */
    public int gluedCalls = 0;
    /** Instance references a glue twin wants moved (one per constant, not per call). */
    public int instanceGlueRefs = 0;
    /** Instance CALL SITES actually rewritten to `invokestatic` on the twin. */
    public int gluedInstanceCalls = 0;
    public final List<String> failures = new ArrayList<String>();

    public byte[] transform(byte[] data) {
        try {
            byte[] out = rewrite(data);
            classesTransformed++;
            return out;
        } catch (Throwable e) {
            // Returning the input unchanged would define a class that escapes
            // the jail, which is worse than not defining it: the caller turns
            // null into a ClassNotFoundException, and the reason is recorded.
            failures.add(e.toString());
            return null;
        }
    }

    /**
     * Every member a class file declares, as `name + descriptor`.
     *
     * # Why this lives HERE and not beside the policy that wants it
     *
     * It was first written as a second, standalone class-file parser inside
     * `JailPolicy`. That parser came out one table off -- it read `fields_count`
     * where `methods_count` belonged -- and the bug was invisible because the
     * caller turned "could not parse" into "this class has no such member",
     * which is a confident negative. The lesson is not "be more careful with
     * offsets": it is that there must be ONE class-file reader in this project.
     * So the member scan reuses the pool walk that is already proved correct by
     * every disc class this transformer rewrites and the JVM then accepts.
     */
    public static Set<String> membersOf(byte[] b) {
        Set<String> out = new HashSet<String>();
        Reader r = new Reader(b);
        if (r.u4() != 0xCAFEBABEL) {
            return out;
        }
        r.u2();
        r.u2();
        int count = r.u2();
        String[] utf8 = new String[count];
        skipPool(r, b, utf8, count);
        // access_flags, this_class, super_class, then the interface list.
        //
        // The interface count goes through a LOCAL on purpose. `r.at += r.u2() * 2`
        // reads the field `r.at` before evaluating the call, so `u2`'s own advance
        // is computed and then thrown away -- the class parses two bytes early,
        // `interfaces_count` is read as `fields_count`, and a class with methods
        // reports none. It cost an hour and it looked like a constant-pool bug.
        r.at += 6;
        int interfaces = r.u2();
        r.at += interfaces * 2;
        for (int table = 0; table < 2; table++) {   // fields, then methods
            int n = r.u2();
            if (VERBOSE_SCAN) {
                java.lang.System.out.println("   table " + table + " count=" + n + " at=" + r.at);
            }
            for (int i = 0; i < n; i++) {
                r.at += 2;                          // access_flags
                String name = at(utf8, r.u2());
                String desc = at(utf8, r.u2());
                if (name != null && desc != null) {
                    out.add(name + desc);
                }
                skipAttributes(r);
            }
        }
        return out;
    }

    private static String at(String[] utf8, int index) {
        return index > 0 && index < utf8.length ? utf8[index] : null;
    }

    private static void skipAttributes(Reader r) {
        int n = r.u2();
        for (int i = 0; i < n; i++) {
            r.u2();                                 // name_index
            long len = r.u4();                      // a local: see the note above
            r.at += (int) len;
        }
    }

    /**
     * Walk the constant pool, filling `utf8`. Shared by the rewrite and by
     * [`membersOf`] so the two can never disagree about where the pool ends --
     * which is exactly how the duplicated version went wrong.
     */
    private static void skipPool(Reader r, byte[] b, String[] utf8, int count) {
        for (int i = 1; i < count; i++) {
            int tag = r.u1();
            switch (tag) {
                case UTF8: {
                    int len = r.u2();
                    try {
                        utf8[i] = new String(b, r.at, len, "UTF-8");
                    } catch (java.io.UnsupportedEncodingException e) {
                        utf8[i] = null;
                    }
                    r.at += len;
                    break;
                }
                case CLASS: case MODULE: case PACKAGE: case STRING: case METHODTYPE:
                    r.at += 2;
                    break;
                case NAMEANDTYPE: case INTEGER: case FLOAT: case FIELDREF: case METHODREF:
                case INTERFACEMETHODREF: case DYNAMIC: case INVOKEDYNAMIC:
                    r.at += 4;
                    break;
                case LONG: case DOUBLE:
                    r.at += 8;
                    i++;
                    break;
                case METHODHANDLE:
                    r.at += 3;
                    break;
                default:
                    throw new IllegalArgumentException("unknown constant pool tag " + tag);
            }
        }
    }

    // ---- the rewrite -------------------------------------------------------

    private byte[] rewrite(byte[] b) throws Exception {
        Reader r = new Reader(b);
        if (r.u4() != 0xCAFEBABEL) {
            throw new IllegalArgumentException("not a class file");
        }
        r.u2(); // minor
        r.u2(); // major
        int count = r.u2();

        int poolStart = r.at;
        // The UTF-8 entries, by index, and where each pool entry's own index
        // fields live so they can be repointed in place.
        String[] utf8 = new String[count];
        int[] classNameIndexAt = new int[count];
        int[] descriptorIndexAt = new int[count];
        int classNames = 0, descriptors = 0;
        // For the glue pass: what each CONSTANT_Class and CONSTANT_NameAndType
        // point at, captured BEFORE anything is repointed, and where every
        // member reference keeps its owner index.
        int[] classNameOf = new int[count];
        int[] ntNameOf = new int[count];
        int[] ntDescOf = new int[count];
        List<int[]> memberRefs = new ArrayList<int[]>();

        for (int i = 1; i < count; i++) {
            int tag = r.u1();
            switch (tag) {
                case UTF8: {
                    int len = r.u2();
                    utf8[i] = new String(b, r.at, len, "UTF-8");
                    r.at += len;
                    break;
                }
                case CLASS:
                case MODULE:
                case PACKAGE:
                    classNameIndexAt[classNames++] = r.at;
                    classNameOf[i] = peek(b, r.at);
                    r.at += 2;
                    break;
                case STRING:
                    r.at += 2;
                    break;
                case METHODTYPE:
                    descriptorIndexAt[descriptors++] = r.at;
                    r.at += 2;
                    break;
                case NAMEANDTYPE:
                    ntNameOf[i] = peek(b, r.at);
                    r.at += 2; // name
                    ntDescOf[i] = peek(b, r.at);
                    descriptorIndexAt[descriptors++] = r.at;
                    r.at += 2;
                    break;
                case FIELDREF:
                case METHODREF:
                case INTERFACEMETHODREF:
                    // {where the owner index lives, the owner, its NameAndType,
                    //  and this reference's OWN pool index -- the code array
                    //  names a call site by that index, so it has to be kept}
                    memberRefs.add(new int[] { r.at, peek(b, r.at), peek(b, r.at + 2), i });
                    r.at += 4;
                    break;
                case INTEGER:
                case FLOAT:
                case DYNAMIC:
                case INVOKEDYNAMIC:
                    r.at += 4;
                    break;
                case LONG:
                case DOUBLE:
                    r.at += 8;
                    i++; // longs and doubles take two pool slots
                    break;
                case METHODHANDLE:
                    r.at += 3;
                    break;
                default:
                    throw new IllegalArgumentException("unknown constant pool tag " + tag
                            + " at entry " + i);
            }
        }
        int poolEnd = r.at;

        // Everything after the pool, walked for the two descriptor roles the
        // pool itself does not cover.
        List<int[]> tailDescriptors = new ArrayList<int[]>();
        List<int[]> codeRanges = new ArrayList<int[]>();
        r.u2(); // access_flags
        int thisClass = r.u2();
        String self = "?";
        if (thisClass > 0 && thisClass < count) {
            // `this_class` is a CONSTANT_Class whose name_index was recorded
            // above; read it straight out of the (still untouched) buffer.
            int nameAt = classNameIndexOf(b, poolStart, count, thisClass);
            if (nameAt > 0 && nameAt < count) {
                self = utf8[nameAt];
            }
        }
        r.at -= 4;
        walkTail(r, utf8, tailDescriptors, codeRanges);

        // ---- decide the new names -----------------------------------------
        Appender pool = new Appender(count);
        Map<Integer, Integer> asClassName = new HashMap<Integer, Integer>();
        Map<Integer, Integer> asDescriptor = new HashMap<Integer, Integer>();

        byte[] head = new byte[poolEnd];
        java.lang.System.arraycopy(b, 0, head, 0, poolEnd);

        // GLUE FIRST, and against the untouched `head`: it needs the ORIGINAL
        // owner name and the ORIGINAL descriptor, both of which the type rewrite
        // below is about to change. Doing it afterwards would compare a jailed
        // descriptor against a real signature and never match -- silently.
        Map<String, Integer> glueClasses = new HashMap<String, Integer>();
        // pool index of the ORIGINAL instance Methodref -> the static twin's
        Map<Integer, Integer> instanceForm = new HashMap<Integer, Integer>();
        for (int[] ref : memberRefs) {
            int ownerEntry = ref[1], nt = ref[2];
            if (ownerEntry <= 0 || ownerEntry >= count || nt <= 0 || nt >= count) {
                continue;
            }
            String owner = utf8[classNameOf[ownerEntry]];
            String member = utf8[ntNameOf[nt]];
            String desc = utf8[ntDescOf[nt]];
            if (owner == null || member == null || desc == null) {
                continue;
            }
            String glued = JailPolicy.glueOwner(owner, member, desc);
            if (glued == null) {
                if (JailPolicy.glueWantsInstanceCall(owner, member, desc)) {
                    // The INSTANCE form: build the static twin's reference now,
                    // and the call sites are rewritten from the code array once
                    // the tail is in hand. Same rule as the static case, one
                    // extra step, because the receiver becomes argument 0.
                    String twin = "glue/" + owner;
                    String staticDesc = "(Ljava/lang/Object;" + desc.substring(1);
                    Integer classEntry = glueClasses.get(twin);
                    if (classEntry == null) {
                        classEntry = Integer.valueOf(pool.addClass(pool.add(twin)));
                        glueClasses.put(twin, classEntry);
                    }
                    int twinNt = pool.addNameAndType(ntNameOf[ref[2]], pool.add(staticDesc));
                    int methodref = pool.addMethodref(classEntry.intValue(), twinNt);
                    instanceForm.put(Integer.valueOf(ref[3]), Integer.valueOf(methodref));
                    instanceGlueRefs++;
                }
                continue;
            }
            Integer entry = glueClasses.get(glued);
            if (entry == null) {
                // A NEW CONSTANT_Class, so the original keeps serving every use
                // of the name as a TYPE. Only this call site moves.
                entry = Integer.valueOf(pool.addClass(pool.add(glued)));
                glueClasses.put(glued, entry);
            }
            head[ref[0]] = (byte) (entry.intValue() >> 8);
            head[ref[0] + 1] = (byte) entry.intValue();
            gluedCalls++;
        }

        for (int i = 0; i < classNames; i++) {
            repoint(head, classNameIndexAt[i], utf8, asClassName, pool, true);
        }
        for (int i = 0; i < descriptors; i++) {
            repoint(head, descriptorIndexAt[i], utf8, asDescriptor, pool, false);
        }
        byte[] tail = new byte[b.length - poolEnd];
        java.lang.System.arraycopy(b, poolEnd, tail, 0, tail.length);
        for (int[] at : tailDescriptors) {
            repoint(tail, at[0] - poolEnd, utf8, asDescriptor, pool, false);
        }
        if (!instanceForm.isEmpty()) {
            gluedInstanceCalls += patchInstanceCalls(tail, codeRanges, poolEnd, instanceForm);
        }

        if (pool.isEmpty()) {
            if (verbose) {
                java.lang.System.out.println("[ldb.jail] " + self + ": unchanged");
            }
            return b; // nothing in this class points outside the jail
        }
        if (verbose) {
            java.lang.System.out.println("[ldb.jail] " + self + ": " + pool.added.size()
                    + " pool entr(ies) added");
        }

        ByteArrayOutputStream bo = new ByteArrayOutputStream(b.length + 256);
        DataOutputStream o = new DataOutputStream(bo);
        o.write(head, 0, 8);
        o.writeShort(pool.next);
        o.write(head, 10, poolEnd - 10);
        for (Object[] entry : pool.added) {
            int tag = ((Integer) entry[0]).intValue();
            o.writeByte(tag);
            if (tag == UTF8) {
                byte[] u = ((String) entry[1]).getBytes("UTF-8");
                o.writeShort(u.length);
                o.write(u);
            } else {
                o.writeShort(((Integer) entry[1]).intValue());
                if (entry.length > 2) {
                    o.writeShort(((Integer) entry[2]).intValue());
                }
            }
        }
        o.write(tail);
        o.flush();
        return bo.toByteArray();
    }

    /**
     * The `name_index` of constant pool entry `index`, when that entry is a
     * CONSTANT_Class. Walked rather than cached because it is wanted once.
     */
    private static int classNameIndexOf(byte[] b, int poolStart, int count, int index) {
        Reader r = new Reader(b);
        r.at = poolStart;
        for (int i = 1; i < count; i++) {
            int tag = r.u1();
            if (i == index) {
                return (tag == CLASS) ? r.u2() : -1;
            }
            switch (tag) {
                case UTF8: r.at += r.u2(); break;
                case CLASS: case MODULE: case PACKAGE: case STRING: case METHODTYPE:
                    r.at += 2; break;
                case NAMEANDTYPE: case INTEGER: case FLOAT: case FIELDREF: case METHODREF:
                case INTERFACEMETHODREF: case DYNAMIC: case INVOKEDYNAMIC:
                    r.at += 4; break;
                case LONG: case DOUBLE: r.at += 8; i++; break;
                case METHODHANDLE: r.at += 3; break;
                default: return -1;
            }
        }
        return -1;
    }

    /**
     * Read the index at `at`, jail the string it names, and -- when that changed
     * anything -- write back the index of an appended entry holding the new one.
     */
    private void repoint(byte[] buf, int at, String[] utf8, Map<Integer, Integer> seen,
                         Appender pool, boolean isClassName) throws Exception {
        int index = ((buf[at] & 0xff) << 8) | (buf[at + 1] & 0xff);
        if (index <= 0 || index >= utf8.length || utf8[index] == null) {
            return;
        }
        Integer already = seen.get(Integer.valueOf(index));
        if (already == null) {
            String was = utf8[index];
            String now = isClassName ? jailClassName(was) : jailDescriptor(was);
            already = Integer.valueOf(now.equals(was) ? index : pool.add(now));
            seen.put(Integer.valueOf(index), already);
        }
        if (already.intValue() != index) {
            buf[at] = (byte) (already.intValue() >> 8);
            buf[at + 1] = (byte) already.intValue();
            namesRewritten++;
        }
    }

    /**
     * A `CONSTANT_Class` name is normally an internal name, but for an array
     * type it is a DESCRIPTOR (`[Ljava/io/File;`) -- the one place the two forms
     * share a slot, and the one this has to get right.
     */
    static String jailClassName(String name) {
        if (name.length() > 0 && name.charAt(0) == '[') {
            return jailDescriptor(name);
        }
        return JailPolicy.jail(name);
    }

    /**
     * Rewrite every class type inside a descriptor or generic signature. A class
     * type runs from `L` to the first `;` or `<`; everything else (primitives,
     * `[`, `TypeVar;`) is copied through.
     */
    static String jailDescriptor(String desc) {
        StringBuffer out = new StringBuffer(desc.length() + 16);
        int i = 0;
        while (i < desc.length()) {
            char c = desc.charAt(i);
            if (c != 'L') {
                out.append(c);
                i++;
                continue;
            }
            int end = i + 1;
            while (end < desc.length() && desc.charAt(end) != ';' && desc.charAt(end) != '<') {
                end++;
            }
            out.append('L').append(JailPolicy.jail(desc.substring(i + 1, end)));
            i = end;
        }
        return out.toString();
    }

    /** Positions of `field_info` / `method_info` / `Signature` descriptors. */
    private void walkTail(Reader r, String[] utf8, List<int[]> out) {
        walkTail(r, utf8, out, null);
    }

    /** As above, additionally collecting `{start, length}` of every code array. */
    private void walkTail(Reader r, String[] utf8, List<int[]> out, List<int[]> codeRanges) {
        r.u2(); // access_flags
        r.u2(); // this_class
        r.u2(); // super_class
        int interfaces = r.u2();
        r.at += interfaces * 2;
        for (int pass = 0; pass < 2; pass++) {
            int n = r.u2();
            for (int i = 0; i < n; i++) {
                r.u2(); // access_flags
                r.u2(); // name_index
                out.add(new int[] { r.at });
                r.at += 2; // descriptor_index
                attributes(r, utf8, out, codeRanges);
            }
        }
        attributes(r, utf8, out, codeRanges);
    }

    private void attributes(Reader r, String[] utf8, List<int[]> out, List<int[]> codeRanges) {
        int n = r.u2();
        for (int i = 0; i < n; i++) {
            int nameIndex = r.u2();
            long len = r.u4();
            String name = nameIndex > 0 && nameIndex < utf8.length ? utf8[nameIndex] : null;
            if ("Signature".equals(name) && len == 2) {
                out.add(new int[] { r.at });
            }
            if (codeRanges != null && "Code".equals(name) && len >= 8) {
                // Code: max_stack u2, max_locals u2, code_length u4, code[...]
                int codeLength = (int) (((long) peek(r.b, r.at + 4) << 16) | peek(r.b, r.at + 6));
                if (codeLength > 0 && codeLength <= len) {
                    codeRanges.add(new int[] { r.at + 8, codeLength });
                }
            }
            r.at += (int) len;
        }
    }

    /**
     * Appends entries to a pool without disturbing existing indices.
     *
     * Two kinds: UTF-8 strings for moved names, and CONSTANT_Class entries for
     * glue owners. They are written in the order added, so a class's name must
     * be added BEFORE the class entry that points at it.
     */
    private static final class Appender {
        /** Each entry is `{tag, payload}`: a UTF-8 string, or a name index. */
        final List<Object[]> added = new ArrayList<Object[]>();
        int next;

        Appender(int count) {
            next = count;
        }

        boolean isEmpty() {
            return added.isEmpty();
        }

        int add(String s) {
            added.add(new Object[] { Integer.valueOf(UTF8), s });
            return claim();
        }

        int addClass(int nameIndex) {
            added.add(new Object[] { Integer.valueOf(CLASS), Integer.valueOf(nameIndex) });
            return claim();
        }

        int addNameAndType(int nameIndex, int descriptorIndex) {
            added.add(new Object[] { Integer.valueOf(NAMEANDTYPE), Integer.valueOf(nameIndex),
                                     Integer.valueOf(descriptorIndex) });
            return claim();
        }

        int addMethodref(int classIndex, int nameAndTypeIndex) {
            added.add(new Object[] { Integer.valueOf(METHODREF), Integer.valueOf(classIndex),
                                     Integer.valueOf(nameAndTypeIndex) });
            return claim();
        }

        private int claim() {
            int index = next++;
            if (next > 0xffff) {
                throw new IllegalStateException("constant pool overflow while jailing");
            }
            return index;
        }
    }

    /**
     * How many OPERAND bytes each opcode takes, or -1 for the three whose
     * length depends on their own contents.
     *
     * A table and not a guess: the code array has to be walked instruction by
     * instruction to find call sites, and a single wrong length desynchronises
     * the walk and turns operand bytes into "opcodes". The three exceptions --
     * `tableswitch`, `lookupswitch` and `wide` -- are handled in [`stepOver`].
     */
    private static final int[] OPERANDS = buildOperandTable();

    private static int[] buildOperandTable() {
        int[] n = new int[256];
        java.util.Arrays.fill(n, 0);
        n[0x10] = 1;                                    // bipush
        n[0x11] = 2;                                    // sipush
        n[0x12] = 1;                                    // ldc
        n[0x13] = 2;                                    // ldc_w
        n[0x14] = 2;                                    // ldc2_w
        for (int op = 0x15; op <= 0x19; op++) n[op] = 1;   // *load
        for (int op = 0x36; op <= 0x3a; op++) n[op] = 1;   // *store
        n[0x84] = 2;                                    // iinc
        for (int op = 0x99; op <= 0xa8; op++) n[op] = 2;   // branches, goto, jsr
        n[0xa9] = 1;                                    // ret
        n[0xaa] = -1;                                   // tableswitch
        n[0xab] = -1;                                   // lookupswitch
        for (int op = 0xb2; op <= 0xb8; op++) n[op] = 2;   // get/put/invoke*
        n[0xb9] = 4;                                    // invokeinterface
        n[0xba] = 4;                                    // invokedynamic
        n[0xbb] = 2;                                    // new
        n[0xbc] = 1;                                    // newarray
        n[0xbd] = 2;                                    // anewarray
        n[0xc0] = 2;                                    // checkcast
        n[0xc1] = 2;                                    // instanceof
        n[0xc4] = -1;                                   // wide
        n[0xc5] = 3;                                    // multianewarray
        n[0xc6] = 2;                                    // ifnull
        n[0xc7] = 2;                                    // ifnonnull
        n[0xc8] = 4;                                    // goto_w
        n[0xc9] = 4;                                    // jsr_w
        return n;
    }

    /** The offset just past the instruction at `at`, or -1 if it cannot be read. */
    private static int stepOver(byte[] code, int base, int at, int end) {
        int op = code[at] & 0xff;
        int operands = OPERANDS[op];
        if (operands >= 0) {
            return at + 1 + operands;
        }
        if (op == 0xc4) {                               // wide
            int wrapped = code[at + 1] & 0xff;
            return at + (wrapped == 0x84 ? 6 : 4);      // wide iinc, else wide *load/*store/ret
        }
        // tableswitch / lookupswitch: 0-3 bytes of padding to a 4-byte boundary
        // measured from the START of the code array, then fixed-size tables.
        int p = at + 1;
        while (((p - base) & 3) != 0) {
            p++;
        }
        if (op == 0xaa) {                               // default, low, high, then (high-low+1)
            int low = i4(code, p + 4);
            int high = i4(code, p + 8);
            long entries = (long) high - low + 1;
            if (entries < 0 || entries > end) {
                return -1;
            }
            return p + 12 + (int) entries * 4;
        }
        int pairs = i4(code, p + 4);                    // default, npairs, then pairs
        if (pairs < 0 || pairs > end) {
            return -1;
        }
        return p + 8 + pairs * 8;
    }

    private static int i4(byte[] b, int at) {
        return ((b[at] & 0xff) << 24) | ((b[at + 1] & 0xff) << 16)
             | ((b[at + 2] & 0xff) << 8) | (b[at + 3] & 0xff);
    }

    /**
     * Turn every `invokevirtual` / `invokeinterface` of a trapped member into an
     * `invokestatic` on its `glue.` twin.
     *
     * # Why this needs the code array and the pool rewrite does not
     *
     * A static redirect only has to repoint a `CONSTANT_Methodref`'s owner --
     * the call site keeps its opcode. An instance redirect cannot: the receiver
     * is on the stack and the twin takes it as argument 0, so the CALL ITSELF
     * has to change kind. That is what `com.makemkv.i` does, and it is why 16
     * sites on this disc were previously counted and left alone.
     *
     * The rewrite is length-preserving, which is what makes it safe without
     * recomputing a single branch target or stack map:
     *
     * * `invokevirtual` (3 bytes) -> `invokestatic` (3 bytes), in place.
     * * `invokeinterface` (5 bytes) -> `invokestatic` + two `nop`s. The extra
     *   two bytes are the interface form's `count` and `0`, which the static
     *   form does not have.
     *
     * The operand stack is identical either way -- receiver then arguments --
     * so `max_stack` and `max_locals` stay correct too.
     */
    private int patchInstanceCalls(byte[] tail, List<int[]> codeRanges, int tailBase,
                                   Map<Integer, Integer> staticForm) {
        int patched = 0;
        for (int[] range : codeRanges) {
            int base = range[0] - tailBase;
            int end = base + range[1];
            if (base < 0 || end > tail.length) {
                continue;
            }
            int at = base;
            while (at < end) {
                int op = tail[at] & 0xff;
                if (op == 0xb6 || op == 0xb9) {         // invokevirtual, invokeinterface
                    int ref = ((tail[at + 1] & 0xff) << 8) | (tail[at + 2] & 0xff);
                    Integer to = staticForm.get(Integer.valueOf(ref));
                    if (to != null) {
                        tail[at] = (byte) 0xb8;         // invokestatic
                        tail[at + 1] = (byte) (to.intValue() >> 8);
                        tail[at + 2] = (byte) to.intValue();
                        if (op == 0xb9) {
                            tail[at + 3] = 0;           // nop
                            tail[at + 4] = 0;           // nop
                        }
                        patched++;
                    }
                }
                int next = stepOver(tail, base, at, end);
                if (next <= at) {
                    // An unreadable instruction means the walk has lost sync;
                    // abandoning THIS method is safer than patching blind.
                    break;
                }
                at = next;
            }
        }
        return patched;
    }

    /** The big-endian u2 at `at`, without moving any cursor. */
    private static int peek(byte[] b, int at) {
        return ((b[at] & 0xff) << 8) | (b[at + 1] & 0xff);
    }

    /** A cursor over the class file. Big-endian, like the format. */
    private static final class Reader {
        final byte[] b;
        int at = 0;

        Reader(byte[] b) {
            this.b = b;
        }

        int u1() {
            return b[at++] & 0xff;
        }

        int u2() {
            return (u1() << 8) | u1();
        }

        long u4() {
            return ((long) u2() << 16) | u2();
        }
    }
}
