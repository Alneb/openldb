//! What `extract` decides BEFORE it writes anything.
//!
//! These are the decisions that turn a wrong key into a file of noise, so they
//! are tested away from a drive: which files are AACS content, where a file
//! lands, and whether the result SAYS it is still encrypted.

use ldb_disc::extract::{basename, is_content, target_for, Extracted, Extraction, Payload};
use std::path::{Path, PathBuf};

#[test]
fn only_the_streams_are_treated_as_aacs_content() {
    // The real paths from MY_OWN_PRIVATE_IDAHO. Everything that is not a stream
    // must copy without a key, which is what makes a keyless `dump` produce a
    // complete and usable BDMV tree instead of nothing.
    for stream in [
        "/BDMV/STREAM/00274.m2ts",
        "/BDMV/STREAM/SSIF/00001.ssif",
        "/BDMV/STREAM/X.M2TS",
    ] {
        assert!(is_content(stream), "{stream} is AACS content");
    }
    for plain in [
        "/BDMV/index.bdmv",
        "/BDMV/MovieObject.bdmv",
        "/BDMV/PLAYLIST/00001.mpls",
        "/BDMV/CLIPINF/00274.clpi",
        "/BDMV/JAR/00001.jar",
        "/BDMV/BDJO/00000.bdjo",
        "/AACS/Unit_Key_RO.inf",
    ] {
        assert!(!is_content(plain), "{plain} is plaintext on the disc");
    }
}

#[test]
fn a_single_file_lands_where_the_caller_meant() {
    assert_eq!(basename("/BDMV/STREAM/00274.m2ts"), "00274.m2ts");
    assert_eq!(basename("/BDMV/"), "BDMV");
    // No --out: the file's own name, here.
    assert_eq!(
        target_for("/BDMV/index.bdmv", None),
        PathBuf::from("index.bdmv")
    );
    // --out naming a FILE: exactly that file, name and all.
    assert_eq!(
        target_for(
            "/BDMV/index.bdmv",
            Some(Path::new("/tmp/somewhere/else.bin"))
        ),
        PathBuf::from("/tmp/somewhere/else.bin")
    );
    // --out naming an existing DIRECTORY: inside it, under the disc's name.
    let dir = std::env::temp_dir();
    assert_eq!(
        target_for("/BDMV/index.bdmv", Some(&dir)),
        dir.join("index.bdmv")
    );
}

#[test]
fn every_payload_state_explains_itself_and_encryption_is_never_silent() {
    let decrypted = Payload::Decrypted {
        source: "the keystore".into(),
        tail: 0,
    };
    assert!(decrypted.explain().contains("DECRYPTED"));
    assert!(!decrypted.is_encrypted());

    // A partial trailing unit must be MENTIONED, not dropped.
    let tailed = Payload::Decrypted {
        source: "--vuk".into(),
        tail: 17,
    };
    assert!(
        tailed.explain().contains("17"),
        "the undecrypted tail is named: {}",
        tailed.explain()
    );

    // The two ways a file stays ciphertext both say so, and both count.
    let none = Payload::Encrypted {
        why: "no key was available at all".into(),
    };
    assert!(none.explain().contains("STILL ENCRYPTED"));
    assert!(none.is_encrypted());
    assert!(
        Payload::NotAttempted.is_encrypted(),
        "--raw output is not playable either"
    );
    assert!(!Payload::Plain.is_encrypted());
}

#[test]
fn a_summary_counts_what_did_not_decrypt() {
    let mut got = Extraction::default();
    let mut push = |name: &str, bytes: u64, payload: Payload| {
        got.bytes += bytes;
        got.files.push(Extracted {
            source: name.into(),
            target: format!("/tmp/{name}"),
            bytes,
            declared: bytes,
            payload,
        });
    };
    push("index.bdmv", 240, Payload::Plain);
    push(
        "00274.m2ts",
        6144,
        Payload::Decrypted {
            source: "the keystore".into(),
            tail: 0,
        },
    );
    push(
        "00275.m2ts",
        6144,
        Payload::Encrypted {
            why: "no key".into(),
        },
    );
    got.directories = 3;

    assert_eq!(got.encrypted(), 1);
    assert_eq!(got.undecrypted(), 1);
    let line = got.summary();
    assert!(line.contains("3 file(s)"), "{line}");
    assert!(line.contains("3 directories"), "{line}");
    // The claim that must never be quiet.
    assert!(line.contains("1 STILL ENCRYPTED"), "{line}");

    // And a clean extraction does not invent a warning it does not have.
    got.files.pop();
    assert_eq!(got.encrypted(), 0);
    assert!(!got.summary().contains("ENCRYPTED"), "{}", got.summary());
}

/// The probe sample must end on an Aligned Unit boundary.
///
/// # Why this has a test of its own
///
/// The streaming rip takes a bounded sample of a clip and probes it to build
/// the track plan. AACS content decrypts a whole 6144-byte Aligned Unit at a
/// time, so a span ending mid-unit leaves the tail as CIPHERTEXT — and a probe
/// of ciphertext finds no streams and blames the prober, a failure this project
/// has already paid for once. The rounding is therefore load-bearing, and it
/// was arithmetic inline in a copy loop where nothing could see it.
#[test]
fn a_bounded_read_ends_on_a_whole_aligned_unit() {
    use ldb_disc::extract::bounded_span;
    const UNIT: u64 = 6144;
    let big = 1_000_000_000u64;

    // No limit is the whole file, which is what every caller but one wants.
    assert_eq!(bounded_span(big, None), big);

    // Anything short of a unit still reads a full one: less cannot be
    // decrypted at all.
    assert_eq!(bounded_span(big, Some(1)), UNIT);
    assert_eq!(bounded_span(big, Some(UNIT - 1)), UNIT);
    assert_eq!(bounded_span(big, Some(UNIT)), UNIT);
    assert_eq!(bounded_span(big, Some(UNIT + 1)), 2 * UNIT);

    // The real call: 24 MB is not a multiple of 6144, so it rounds up.
    let asked = 24 * 1024 * 1024;
    let got = bounded_span(big, Some(asked));
    assert!(got >= asked, "never less than asked for");
    assert_eq!(got % UNIT, 0, "and always a whole number of units");
    assert!(got - asked < UNIT, "rounding up, not over-reading");

    // Asking for more than exists yields the file, not an error -- a clip
    // shorter than the sample is a legitimate title, not a failure.
    assert_eq!(bounded_span(1000, Some(big)), 1000);
    assert_eq!(bounded_span(0, Some(big)), 0);
}

/// A disc cannot name an entry that writes outside the directory it was given.
///
/// # Why refuse rather than sanitise
///
/// The volume label is REWRITTEN by `disc_slug` and that is right for a label.
/// It would be wrong here: the BD-J JVM opens these files **by their real
/// names**, so a rewritten `00001.mpls` is a file the disc's own code cannot
/// find — the same shape as the bug where a navigation subtree was copied one
/// directory too deep and "all 91 BD-J titles reported nothing".
///
/// So the check is structural — every component must be an ordinary one — and a
/// name that is not gets refused and reported, not quietly renamed.
#[test]
fn a_disc_named_entry_cannot_escape_the_directory_it_is_written_into() {
    use ldb_disc::extract::stays_inside;

    // Ordinary names, which must keep working exactly as they are.
    //
    // `a//b` is among them deliberately, and it is where this test was wrong
    // first: an empty component collapses to nothing, so the path normalises to
    // `a/b` and stays inside. Refusing it would reject a harmless name. That
    // collapsing is precisely why the check asks `Components` instead of
    // searching the string -- a textual rule would have to decide about `//`,
    // and would probably decide wrongly.
    for ok in [
        "00001.mpls",
        "BDJO/00000.bdjo",
        "JAR/00001.jar",
        "a b c.txt",
        "UPPER.MPLS",
        "a//b",
    ] {
        assert!(stays_inside(ok), "{ok:?} is an ordinary relative path");
    }

    // Everything that leaves, or could.
    for bad in [
        "..",
        "../x",
        "a/../../b",
        "/absolute",
        "/",
        "",
        "./x",
        "with\0nul",
    ] {
        assert!(!stays_inside(bad), "{bad:?} must be refused");
    }

    // The property that actually matters, checked structurally rather than by
    // pattern: anything accepted stays under the directory it is joined to.
    let root = std::path::Path::new("/out/tree");
    for name in ["00001.mpls", "BDJO/00000.bdjo", "a b c.txt"] {
        assert!(stays_inside(name));
        let joined = root.join(name);
        assert!(
            joined.starts_with(root),
            "{name:?} escaped to {}",
            joined.display()
        );
        assert!(
            !joined
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
            "{name:?} smuggled a parent component"
        );
    }
}

// ---------------------------------------------------------------------------
// `to_writer` end to end, on a synthetic disc
// ---------------------------------------------------------------------------

mod on_a_disc {
    use ldb_aacs::testunit::{encrypt_unit, plain_unit};
    use ldb_disc::extract::{to_writer, Keys, Payload};
    use ldb_udf::{testimage, BytesSectors, UdfVolume};

    const UNIT_KEY: [u8; 16] = [0x5A; 16];
    const STREAM: &str = "BDMV/STREAM/00001.m2ts";

    /// Encrypt under the test's own key.
    fn encrypted_unit(plain: &[u8], indicator: u8) -> Vec<u8> {
        encrypt_unit(plain, &UNIT_KEY, indicator)
    }

    fn extract(stream: &[u8], unit_key: [u8; 16]) -> (Vec<u8>, Payload) {
        let image = testimage::build(&[(STREAM, stream)]);
        let mut vol = UdfVolume::open(BytesSectors::new(image)).expect("open the synthetic disc");
        let keys = Keys {
            unit_key: Some(unit_key.to_vec()),
            decrypt: true,
            ..Keys::default()
        };
        let mut out = Vec::new();
        let got = to_writer(&mut vol, STREAM, &mut out, "memory", &keys, None, |_, _| {})
            .expect("extract");
        assert_eq!(got.bytes, stream.len() as u64);
        (out, got.payload)
    }

    #[test]
    fn an_hkd_candidate_decrypts_a_stream_and_a_wrong_one_does_not() {
        let stream = encrypted_unit(&plain_unit(0x22), 0x80);
        let image = testimage::build(&[(STREAM, &stream)]);
        let mut vol = UdfVolume::open(BytesSectors::new(image)).expect("open");

        // The clear-key pool is tried after every other source; with nothing
        // else supplied it is the only candidate, and it is still proved.
        let keys = Keys {
            hkd: vec![UNIT_KEY],
            decrypt: true,
            ..Keys::default()
        };
        let mut out = Vec::new();
        let got = to_writer(&mut vol, STREAM, &mut out, "memory", &keys, None, |_, _| {})
            .expect("extract");
        assert!(
            matches!(&got.payload, Payload::Decrypted { source, .. }
                if source.contains("HKD")),
            "{:?}",
            got.payload
        );
        assert_eq!(out, plain_unit(0x22));

        let keys = Keys {
            hkd: vec![[0u8; 16]],
            decrypt: true,
            ..Keys::default()
        };
        let mut out = Vec::new();
        let got = to_writer(&mut vol, STREAM, &mut out, "memory", &keys, None, |_, _| {})
            .expect("extract");
        assert!(
            matches!(got.payload, Payload::Encrypted { .. }),
            "a wrong cached key must not be accepted: {:?}",
            got.payload
        );
        assert_eq!(out, stream, "the ciphertext is written unchanged");
    }

    #[test]
    fn a_stream_that_opens_with_a_clear_unit_is_still_decrypted() {
        // The key used to be judged on unit 0 alone, so this file failed every
        // key and was written out as ciphertext.
        let (a, b, c) = (plain_unit(0x11), plain_unit(0x22), plain_unit(0x33));
        let stream = [
            a.clone(),
            encrypted_unit(&b, 0x40),
            encrypted_unit(&c, 0x80),
        ]
        .concat();
        let (out, payload) = extract(&stream, UNIT_KEY);
        assert!(
            matches!(payload, Payload::Decrypted { tail: 0, .. }),
            "{payload:?}"
        );
        assert_eq!(
            out,
            [a, b, c].concat(),
            "clear unit kept, both variants deciphered"
        );
    }

    #[test]
    fn a_stream_with_no_encrypted_unit_is_copied_and_called_clear() {
        let stream = [plain_unit(0x11), plain_unit(0x22)].concat();
        let (out, payload) = extract(&stream, [0u8; 16]); // any key: none is needed
        assert_eq!(payload, Payload::Clear);
        assert!(!payload.is_encrypted());
        assert_eq!(out, stream);
    }

    fn disc(files: &[(&str, &[u8])]) -> UdfVolume<BytesSectors> {
        UdfVolume::open(BytesSectors::new(testimage::build(files))).expect("open")
    }

    fn keys(unit_key: [u8; 16]) -> Keys {
        Keys {
            unit_key: Some(unit_key.to_vec()),
            decrypt: true,
            ..Keys::default()
        }
    }

    #[test]
    fn a_key_is_judged_on_a_stream_that_opens_encrypted() {
        // 00001 is a clear logo, 00002 the film. Judged on 00001, the right key
        // "failed" and was thrown away; the sample must be 00002.
        let clear = plain_unit(0x11);
        let film = encrypted_unit(&plain_unit(0x22), 0x40);
        let files: [(&str, &[u8]); 2] = [
            ("BDMV/STREAM/00001.m2ts", &clear),
            ("BDMV/STREAM/00002.m2ts", &film),
        ];
        let mut vol = disc(&files);
        assert_eq!(
            ldb_disc::sample_stream(&mut vol).as_deref(),
            Some("/BDMV/STREAM/00002.m2ts")
        );
        let right = ldb_disc::content_trust(&mut vol, &keys(UNIT_KEY));
        assert!(
            matches!(right, ldb_disc::ContentTrust::Proved { .. }),
            "{right:?}"
        );
        let wrong = ldb_disc::content_trust(&mut vol, &keys([0u8; 16]));
        assert!(
            matches!(wrong, ldb_disc::ContentTrust::KeyFails { .. }),
            "{wrong:?}"
        );
    }

    #[test]
    fn a_disc_with_nothing_encrypted_cannot_condemn_a_key() {
        let clear = plain_unit(0x11);
        let mut vol = disc(&[("BDMV/STREAM/00001.m2ts", &clear)]);
        assert_eq!(
            ldb_disc::sample_stream(&mut vol).as_deref(),
            Some("/BDMV/STREAM/00001.m2ts")
        );
        let trust = ldb_disc::content_trust(&mut vol, &keys([0u8; 16]));
        assert!(
            !matches!(trust, ldb_disc::ContentTrust::KeyFails { .. }),
            "{trust:?}"
        );
        assert!(trust.trusted());
    }

    #[test]
    fn a_wrong_key_leaves_the_ciphertext_and_says_so() {
        let stream = [encrypted_unit(&plain_unit(0x11), 0x40), plain_unit(0x22)].concat();
        let (out, payload) = extract(&stream, [0u8; 16]);
        assert!(matches!(payload, Payload::Encrypted { .. }), "{payload:?}");
        assert_eq!(out, stream, "nothing half-decrypted is written");
    }

    /// A symlink planted at the destination must not redirect the write.
    ///
    /// `File::create(target)` followed the link and wrote whatever it pointed
    /// at. Extraction now writes to an `O_EXCL|O_NOFOLLOW` temp in the same
    /// directory and renames it into place, so the link itself is replaced and
    /// the file it named is untouched.
    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_at_the_destination_is_not_written_through() {
        use std::os::unix::fs::symlink;

        let body: &[u8] = b"index bytes that must land in the real output";
        let mut vol = disc(&[("BDMV/index.bdmv", body)]);

        let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("symlink-extract");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("out")).expect("create the output directory");

        let victim = root.join("victim.bin");
        std::fs::write(&victim, b"untouched").expect("write the victim");
        let target = root.join("out/index.bdmv");
        symlink(&victim, &target).expect("plant the symlink");

        let got = ldb_disc::extract::file(
            &mut vol,
            "/BDMV/index.bdmv",
            &target,
            &Keys::default(),
            |_, _| {},
        )
        .expect("extraction must succeed without following the link");

        assert_eq!(got.bytes, body.len() as u64);
        assert_eq!(
            std::fs::read(&victim).expect("read the victim"),
            b"untouched",
            "the write followed the planted symlink out of the destination"
        );
        assert_eq!(std::fs::read(&target).expect("read the output"), body);
        assert!(
            !std::fs::symlink_metadata(&target)
                .expect("stat the output")
                .file_type()
                .is_symlink(),
            "the destination must be a new regular file, not the planted link"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
